//! Background refresh, honoring the native Windows settings
//! "Set Group Policy refresh interval for computers" (default 90 minutes,
//! random offset up to 30) and "Turn off background refresh of Group Policy".
//!
//! User policy is refreshed in the background too, for each domain user with
//! an open logon session, like Windows does while a user is logged on: every 90
//! minutes plus a random part of 30 per user, counted from the logon (which
//! applied the user's policy) or from the daemon's start. The computer policy
//! "User Group Policy refresh interval" (Linux > Group Policy) changes that, or
//! turns it off; when it is not configured, the Windows "Set Group Policy refresh
//! interval for users" in the user's own GPOs applies. The refresh is `lgp
//! update --user` with the computer's credentials: the user's ticket is not
//! needed to read their groups, OU and GPOs. A user whose refresh fails does
//! not hold up the others.
//!
//! The change watch stands in for GPMC's "Group Policy Update...", which Linux
//! computers do not answer: every few minutes (Linux > Group Policy > "Refresh
//! when Group Policy changes", 5 when not configured) it reads, with the
//! computer's credentials, the SOM chain and linked GPOs of the computer and of
//! each logged-on domain user, and compares their fingerprint with the one the
//! principal's last refresh saved ([`watch_due`]). When they differ, that
//! principal is refreshed after a random wait of up to two minutes
//! ([`watch_jitter`]), so that an edited GPO does not send a whole OU to the
//! domain controller in the same second; a user's refresh is made due, and runs
//! in the user refresh like any other (it yields to logons). A poll that fails
//! triggers nothing.
//!
//! Beside them, the daemon watches logon sessions for the logoff work the PAM
//! close hook cannot do ([`crate::sessions`]).

use crate::cse::UserInfo;
use crate::rsop::{self, NativeSettings};
use crate::source::{PolicySource, Principal};
use crate::sys::Sys;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Seconds until the next refresh: interval plus a random part of the offset.
pub fn next_delay(interval_minutes: Option<u32>, offset_minutes: Option<u32>, random: u64) -> u64 {
    // Windows allows 0 (= every 7 seconds); treat it as one minute.
    let interval = u64::from(interval_minutes.unwrap_or(90).clamp(1, 44_640)) * 60;
    let offset = u64::from(offset_minutes.unwrap_or(30).min(1440)) * 60;
    interval + if offset == 0 { 0 } else { random % (offset + 1) }
}

/// Seconds until a user's next background refresh, or `None` when there is
/// none: `machine` is the computer's last RSOP, `user` the user's.
pub fn user_delay(machine: &NativeSettings, user: Option<&NativeSettings>, random: u64) -> Option<u64> {
    if machine.background_refresh_disabled || machine.user_refresh_disabled {
        return None;
    }
    let (interval, offset) = match (machine.user_refresh_minutes, user) {
        (Some(m), _) => (Some(m), machine.user_refresh_offset_minutes),
        (None, Some(u)) => (u.refresh_minutes, u.refresh_offset_minutes),
        (None, None) => (None, None),
    };
    Some(next_delay(interval, offset, random))
}

/// The change watch's rule: the principal is refreshed when the directory's
/// fingerprint is not the one its last refresh saved (or none was saved).
pub fn watch_due(saved: Option<&str>, polled: &str) -> bool {
    saved != Some(polled)
}

/// The longest random wait before a refresh the change watch starts.
pub const WATCH_JITTER_MAX: Duration = Duration::from_secs(120);

/// The random wait before a refresh the change watch starts: 0 to 120 seconds.
pub fn watch_jitter(random: u64) -> Duration {
    Duration::from_secs(random % (WATCH_JITTER_MAX.as_secs() + 1))
}

fn random() -> u64 {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    // xorshift on time and pid: plenty for spreading load across a fleet.
    let mut x = t.as_nanos() as u64 ^ (u64::from(std::process::id()) << 32);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

pub fn run(sys: &Sys) -> Result<()> {
    log::info!("lgp daemon started");
    upgrade_join_setup(sys);
    if let Some(notice) = newer_results_notice(sys) {
        log::error!("{notice}");
    }
    let watched = Mutex::new(Watched::default());
    std::thread::scope(|scope| {
        scope.spawn(|| supervise("the session watch", RESTART_PAUSE, None, || crate::sessions::watch(sys)));
        scope.spawn(|| supervise("the background refresh of user policy", RESTART_PAUSE, None, || user_refresh_loop(sys, &watched)));
        scope.spawn(|| supervise("the change watch", RESTART_PAUSE, None, || watch_loop(sys, &watched)));
        refresh_loop(sys, &watched)
    })
}

/// At start: brings what an earlier lgp's join set up to this version. On a state a
/// newer lgp wrote, or join's own record that does not read, leave and join refuse
/// too, so it says what to do instead of suggesting them.
fn upgrade_join_setup(sys: &Sys) {
    let e = match crate::join::refresh_join_files(sys) {
        Ok(changed) => return changed.iter().for_each(|c| log::info!("upgraded join setup: {c}")),
        Err(e) => e,
    };
    if let Some(n) = e.chain().find_map(|c| c.downcast_ref::<crate::state::NewerFormat>()) {
        log::error!(
            "{} was written by a newer lgp (format {}; this lgp reads up to {}): install that lgp version or a newer one; \
             until then no policy refresh runs, and the file is left as it is",
            n.path,
            n.found,
            n.known
        );
    } else if let Some(u) = e.chain().find_map(|c| c.downcast_ref::<crate::state::UnreadableRecord>()) {
        log::error!(
            "{u}. `lgp leave` and `lgp join` stop on it too: install the lgp version that wrote it, or a newer one; \
             if none did, {} is damaged: put back a copy from before",
            crate::state_paths::STATE_FILE
        );
    } else {
        log::warn!("cannot bring the join setup up to this version (run `lgp leave` and `lgp join` if logins lack it): {e:#}");
    }
}

/// At start, once: the saved results a newer lgp wrote (a downgrade), and what
/// they stop until they are replaced (each such refresh fails with its own error).
fn newer_results_notice(sys: &Sys) -> Option<String> {
    let mut newer: Vec<String> =
        rsop::keys(sys).ok()?.iter().filter_map(|k| rsop::load(sys, k).err()?.downcast::<rsop::NewerResult>().ok()).map(|n| n.path).collect();
    newer.sort();
    (!newer.is_empty()).then(|| {
        format!(
            "results saved by a newer lgp: {}. Until a refresh with the domain reachable replaces each, or lgp is upgraded again, \
             refreshes that cannot read the domain stop before they change anything, and user refreshes stop while the \
             computer's is one of them",
            newer.join(", ")
        )
    })
}

/// How long a thread that stopped waits before it starts again.
const RESTART_PAUSE: Duration = Duration::from_secs(60);

/// Runs `work` (a loop that should never end) again after `pause` whenever it
/// panics or returns, so that a bug in one part does not stop the daemon's
/// others; `runs` limits the runs (tests). Returns how many runs there were.
fn supervise(what: &str, pause: Duration, runs: Option<usize>, mut work: impl FnMut()) -> usize {
    let mut n = 0;
    loop {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut work)) {
            Ok(()) => log::error!("{what} stopped; starting it again in {} seconds", pause.as_secs()),
            Err(p) => log::error!("{what} failed ({}); starting it again in {} seconds", panic_text(&*p), pause.as_secs()),
        }
        n += 1;
        if runs.is_some_and(|max| n >= max) {
            return n;
        }
        std::thread::sleep(pause);
    }
}

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into())
}

fn refresh_loop(sys: &Sys, shared: &Mutex<Watched>) -> Result<()> {
    loop {
        let native = watched(shared).settings.read(sys);
        let delay = next_delay(native.refresh_minutes, native.refresh_offset_minutes, random());
        log::info!("next policy refresh in {} minutes", delay / 60);
        std::thread::sleep(Duration::from_secs(delay));
        if native.background_refresh_disabled {
            log::info!("background refresh is turned off by policy; skipping");
            continue;
        }
        refresh_machine(sys);
    }
}

fn refresh_machine(sys: &Sys) {
    match crate::update_machine(sys, false) {
        Ok(r) => {
            let errors = r.errors.len() + r.extensions.iter().filter(|x| x.status == crate::cse::CseStatus::Error).count();
            log::info!("policy refresh finished: {} GPO(s) applied, {errors} error(s)", r.applied.len());
        }
        Err(e) => log::error!("policy refresh failed: {e:#}"),
    }
}

/// The computer's refresh settings as its last result says them, which the
/// background refresh and the change watch go by.
#[derive(Debug, Default)]
struct LastSettings {
    /// As last read.
    known: Option<NativeSettings>,
    /// The result did not read, and the log said so.
    said: bool,
}

impl LastSettings {
    /// The settings now; the defaults when there is no result. A result that
    /// cannot be read (damaged, or a newer lgp's) is not taken for none: what
    /// was last read still holds, so that a refresh policy turned off stays
    /// off. A daemon that has read none since it started uses the defaults
    /// until a refresh, which replaces the result, says better (offline that
    /// refresh stops before it changes anything). Warns once of each.
    fn read(&mut self, sys: &Sys) -> NativeSettings {
        match rsop::load(sys, "machine") {
            Ok(r) => {
                self.said = false;
                self.known = r.map(|r| r.native);
            }
            Err(e) if !std::mem::replace(&mut self.said, true) => log::warn!(
                "the computer's last result cannot be read ({e:#}): user refreshes wait, and background refresh and the change watch use {}, \
                 until a computer refresh with the domain reachable replaces it (`sudo lgp update` does that now)",
                if self.known.is_some() { "the settings last read" } else { "the defaults, whatever policy says," }
            ),
            Err(_) => {}
        }
        self.known.clone().unwrap_or_default()
    }
}

/// What the change watch and the background refreshes share, and
/// what the watch remembers between its checks.
#[derive(Debug, Default)]
pub struct Watched {
    /// The logged-on domain users whose policy is refreshed in the background: uid -> name.
    users: BTreeMap<u32, String>,
    /// Users whose GPOs changed in the directory: uid -> when their refresh is due.
    due: BTreeMap<u32, Instant>,
    /// By RSOP key: the polled fingerprint that last started a refresh. A
    /// refresh that cannot finish online keeps the old fingerprint in its RSOP;
    /// it is not started again for the same directory (the regular refresh
    /// retries), only when the directory changes again.
    triggered: BTreeMap<String, String>,
    /// By RSOP key, for an RSOP whose fingerprint was read with the user's own
    /// ticket (a logon): when that read was made ([`rsop::Rsop::watch_read`]),
    /// and the first fingerprint the watch read for it with the computer's,
    /// which later polls compare with.
    baselines: BTreeMap<String, (String, String)>,
    /// Where the last poll that worked read; found again after one that
    /// failed, after [`WATCH_REDISCOVER`], or when the configured domain
    /// controller changed.
    connection: Option<Found>,
    /// Checks in a row that could not read the domain, and whether the log
    /// said so: one warning when they keep failing, one line when one works.
    failed_checks: u32,
    said_failing: bool,
    /// The refresh settings, for the background refresh of the computer too.
    settings: LastSettings,
}

/// After this many failed checks in a row the watch has been blind for
/// max(3 intervals, 15 minutes), `minutes` being its interval: then it says so.
pub fn failed_checks_to_warn(minutes: u32) -> u32 {
    15u32.div_ceil(minutes.max(1)).max(3)
}

/// A [`crate::ad::Connection`] the change watch found, when, and the domain
/// controller configured then.
#[derive(Debug, Clone)]
struct Found {
    conn: crate::ad::Connection,
    at: Instant,
    configured_dc: Option<String>,
    /// The last computer refresh's domain controller, by that refresh's time,
    /// when it did not answer the watch: polls read from `conn` instead until
    /// a new refresh (or a new discovery).
    refresh_dc_down: Option<(String, String)>,
}

impl Watched {
    /// Whether to refresh `who`, whose RSOP is `key`, its directory now
    /// reading `polled`: when [`watch_due`] says so, and once per polled value.
    /// After a logon's online read the first check only takes the baseline,
    /// and says so once: an edit made after that line is seen (LAB row 99).
    fn should_refresh(&mut self, sys: &Sys, who: &str, key: &str, polled: &str) -> bool {
        // One that cannot be read is none saved: the refresh this starts replaces it.
        let saved = match rsop::load(sys, key).ok().flatten() {
            // The user's ticket may see other GPOs than the computer's (a GPO
            // only the computer may read), so the watch's own read is the
            // baseline; an offline refresh keeps the online read's time, and so the baseline.
            Some(r) if r.watch_user_ticket => match self.baselines.get(key) {
                Some((read, fp)) if read == r.watch_read() => Some(fp.clone()),
                _ => {
                    log::info!("change watch: watching {who}'s Group Policy from now on");
                    self.baselines.insert(key.to_owned(), (r.watch_read().to_owned(), polled.to_owned()));
                    self.triggered.remove(key);
                    return false;
                }
            },
            last => {
                self.baselines.remove(key);
                last.and_then(|r| r.watch_fingerprint)
            }
        };
        if !watch_due(saved.as_deref(), polled) {
            self.triggered.remove(key);
            return false;
        }
        if self.triggered.get(key).is_some_and(|t| t == polled) {
            return false;
        }
        self.triggered.insert(key.to_owned(), polled.to_owned());
        true
    }

    /// Forgets what it remembers of principals no longer watched (a user who
    /// logged off): their next logon starts afresh.
    fn forget_others(&mut self, keys: &std::collections::BTreeSet<String>) {
        self.triggered.retain(|k, _| keys.contains(k));
        self.baselines.retain(|k, _| keys.contains(k));
    }
}

/// The data, also after a thread panicked holding the lock (it is only maps).
fn watched(shared: &Mutex<Watched>) -> MutexGuard<'_, Watched> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

/// What one poll read: the fingerprint of the computer (`None`: the check was
/// skipped) and of each user it could read, by uid.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Polled {
    pub machine: Option<String>,
    pub users: BTreeMap<u32, String>,
}

/// Reads the fingerprint of the computer and of each user in `src`. The
/// computer's failing fails the poll; a user whose read fails is left out
/// until the next one. Stops before each read when a logon waits for the
/// refresh lock (the logon goes first; the domain controller may be slow).
pub fn poll(sys: &Sys, src: &dyn PolicySource, users: &BTreeMap<u32, String>) -> Result<Polled> {
    use anyhow::Context;
    if logon_waits(sys) {
        return Ok(Polled::default());
    }
    let machine = src.fingerprint(&Principal::Machine).context("cannot read the computer's GPOs")?;
    // Under loopback the user's GPOs come from the computer's chain too.
    let mut polled = Polled { machine: Some(machine.clone()), users: BTreeMap::new() };
    // Not known from a result that cannot be read; a user's refresh would stop on it too.
    let Ok(last) = rsop::load(sys, "machine") else { return Ok(polled) };
    let loopback = last.is_some_and(|r| r.native.loopback_mode.is_some());
    for (uid, name) in users {
        if logon_waits(sys) {
            break;
        }
        match src.fingerprint(&Principal::User { name: name.clone(), ccache: None }) {
            Ok(fp) => {
                polled.users.insert(*uid, if loopback { crate::source::with_loopback(&fp, &machine) } else { fp });
            }
            Err(e) => log::debug!("change watch: cannot read {name}'s GPOs ({e:#}); trying again at the next check"),
        }
    }
    Ok(polled)
}

/// The longest the change watch sleeps at once, so that a shorter interval or
/// Disabled takes effect within about a minute.
const WATCH_STEP: Duration = Duration::from_secs(60);

/// What the change watch does `waited` after its last check, `minutes` being
/// its interval now (`None`: off): sleep this long, or check now (`None`).
pub fn watch_wait(waited: Duration, minutes: Option<u32>) -> Option<Duration> {
    let Some(m) = minutes else { return Some(WATCH_STEP) };
    let interval = Duration::from_secs(u64::from(m) * 60);
    (waited < interval).then(|| (interval - waited).min(WATCH_STEP))
}

/// The change watch (see the module).
fn watch_loop(sys: &Sys, shared: &Mutex<Watched>) {
    let (mut last, mut since) = (None, Instant::now());
    loop {
        let minutes = watched(shared).settings.read(sys).change_watch();
        if minutes != last {
            match minutes {
                Some(m) => log::info!("change watch: checking the domain for changed Group Policy every {m} minute(s)"),
                None => log::info!("change watch: off by policy"),
            }
            last = minutes;
        }
        match watch_wait(since.elapsed(), minutes) {
            Some(step) => std::thread::sleep(step),
            None => {
                watch_tick(sys, shared, &mut |users| poll_domain(sys, shared, users), &mut std::thread::sleep, &mut || refresh_machine(sys));
                since = Instant::now();
            }
        }
    }
}

/// Whether a logon waits for the refresh lock: the watch then stops its check.
fn logon_waits(sys: &Sys) -> bool {
    let waits = crate::engine::logon_pending(sys);
    if waits {
        log::debug!("change watch: a logon waits; stopping this check");
    }
    waits
}

/// A ticket the watch reuses must stay valid for this much longer.
const WATCH_TGT_MIN: Duration = Duration::from_secs(10 * 60);
/// The watch finds a domain controller again at least this often.
const WATCH_REDISCOVER: Duration = Duration::from_secs(60 * 60);

/// [`poll`] on the domain, with the computer's credentials (read only). It
/// takes no refresh lock, so a slow domain controller never keeps a logon
/// waiting: it has its own ticket cache ([`crate::state_paths::WATCH_CCACHE`]), reused
/// while valid, and writes nothing a refresh reads. It reads from the domain
/// controller and site of the last computer refresh (so that both read the
/// same SOMs) unless one is configured (a preferred one: asked first, the one
/// discovery finds when it fails, as a refresh does, but said at debug only;
/// [`crate::ad::preferred`]), with the naming contexts it found,
/// found again after a failed poll, every hour, or when the configured domain
/// controller changed. When the refresh's domain controller does not answer
/// (stopped, unreachable), it reads from the one a new discovery finds, with
/// the refresh's site, until the next computer refresh; so a domain
/// controller that goes away does not leave the watch blind until then.
///
/// A reused ticket keeps the clock offset of the moment it was got, so after
/// a clock step the domain refuses it until it ends: when a read with a reused
/// ticket fails with an error a new ticket can cure ([`kerberos_retry_cause`]),
/// the poll removes it, gets a new one and reads once more.
fn poll_domain(sys: &Sys, shared: &Mutex<Watched>, users: &BTreeMap<u32, String>) -> Result<Polled> {
    if logon_waits(sys) {
        return Ok(Polled::default());
    }
    // Set once the read goes on with the cached ticket. A ticket kinit has just
    // got, or failed to get, would meet the same clock again; and kinit's own
    // error says "Clock skew too great" too, so the text alone cannot tell.
    let reused = std::cell::Cell::new(false);
    let read = |new_ticket: bool| -> Result<Polled> {
        let cfg = crate::config::Config::require(sys)?;
        let ticket = if new_ticket {
            crate::ad::new_watch_ccache(sys, &cfg)
        } else {
            crate::ad::watch_ccache(sys, &cfg, WATCH_TGT_MIN).map(|(ccache, was_reused)| {
                reused.set(was_reused);
                ccache
            })
        };
        let ccache = ticket.map_err(|e| anyhow::Error::new(NoTicket(e)))?;
        let cached = watched(shared).connection.clone().filter(|f| f.at.elapsed() < WATCH_REDISCOVER && f.configured_dc == cfg.domain_controller);
        let discover = || -> Result<Found> {
            let asker = crate::ad::preferred::Asker::Watch { reused: !new_ticket && reused.get() };
            let found = crate::ad::AdSource::discover(sys, &cfg, &ccache, asker)?;
            // A refresh says it (and once): the watch's failures stay at debug
            // until its own count of failed checks says otherwise.
            if let Some(note) = &found.note {
                log::debug!("change watch: {note}");
            }
            Ok(Found { conn: found.conn, at: Instant::now(), configured_dc: cfg.domain_controller.clone(), refresh_dc_down: None })
        };
        // `fresh`: found by this poll, so a second discovery would find the same.
        let (found, fresh) = match cached {
            Some(f) => (f, false),
            None if logon_waits(sys) => return Ok(Polled::default()),
            None => (discover()?, true),
        };
        let mut at = found.conn.clone();
        // The last computer refresh's domain controller, unless it did not answer.
        let mut refresh_dc = None;
        if let Some(r) = rsop::load(sys, "machine").ok().flatten().filter(|r| r.online) {
            if cfg.domain_controller.is_none() {
                refresh_dc = r.dc.map(|dc| (dc, r.time.clone())).filter(|down| found.refresh_dc_down.as_ref() != Some(down));
            }
            at.site = r.site;
        }
        let read_at = |conn: crate::ad::Connection| poll(sys, &crate::ad::AdSource::with_connection(sys, &cfg, conn, ccache.clone(), false), users);
        let Some((dc, time)) = refresh_dc else {
            let polled = read_at(at)?;
            watched(shared).connection = Some(found);
            return Ok(polled);
        };
        let error = match read_at(crate::ad::Connection { dc: dc.clone(), ..at.clone() }) {
            Ok(polled) => {
                watched(shared).connection = Some(found);
                return Ok(polled);
            }
            // A ticket the domain refuses: the caller's new one, not another domain controller.
            Err(e) if kerberos_retry_cause(&format!("{e:#}")).is_some() || logon_waits(sys) => return Err(e),
            Err(e) => e,
        };
        // That domain controller is away (stopped, unreachable): the one a
        // discovery finds now, if another, until the next computer refresh
        // finds one itself, as a refresh would.
        let again = if fresh { found } else { discover()? };
        if again.conn.dc.eq_ignore_ascii_case(&dc) {
            return Err(error);
        }
        let error = format!("{error:#}");
        let what = if no_answer(&error) { "does not answer" } else { "failed" };
        log::info!("change watch: {dc}, the domain controller of the last refresh, {what} ({error}); reading from {} until the next refresh", again.conn.dc);
        let polled = read_at(crate::ad::Connection { site: at.site.clone(), ..again.conn.clone() })?;
        watched(shared).connection = Some(Found { refresh_dc_down: Some((dc, time)), ..again });
        Ok(polled)
    };
    let mut result = read(false);
    if let Err(e) = &result {
        watched(shared).connection = None;
        if let Some(cause) = kerberos_retry_cause(&format!("{e:#}")).filter(|_| reused.get()) {
            log::debug!("change watch: {cause}; getting a new ticket and checking again");
            result = read(true);
            if result.is_err() {
                watched(shared).connection = None;
            }
        }
    }
    result
}

/// Whether a failed read says the domain controller did not answer at all
/// (ldapsearch's "Can't contact LDAP server", a timeout, a refused or
/// unroutable connection), for the change watch's log; any other failure is
/// logged as what it is.
fn no_answer(error: &str) -> bool {
    ["Can't contact LDAP server", "timed out", "Connection refused", "No route to host"].iter().any(|s| error.contains(s))
}

/// A check of the change watch that failed before it had a ticket: kinit
/// failed (or the refused ticket's cache could not be removed), so no ticket
/// was refused, whatever kinit's error says. Shown as the error it holds.
#[derive(Debug)]
struct NoTicket(anyhow::Error);

impl std::fmt::Display for NoTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for NoTicket {}

/// The cause the warning of a change watch that keeps failing names for its
/// last failed check: for one that got no ticket ([`NoTicket`]) that kinit
/// failed, with the clock when its error is a clock one (kinit's "Clock skew
/// too great" is the clock, but no ticket was refused); otherwise
/// [`kerberos_retry_cause`].
fn failure_cause(e: &anyhow::Error) -> Option<String> {
    let cause = kerberos_retry_cause(&format!("{e:#}"));
    if e.downcast_ref::<NoTicket>().is_none() {
        return cause.map(str::to_owned);
    }
    let clock = cause.is_some_and(|c| c.contains("the clock"));
    Some(format!("the watch could not get a ticket{}", if clock { ": the clock differs from the domain controller's" } else { "" }))
}

/// What a new ticket can cure in a failed check of the change watch, for its
/// log: `None` when the error is not a Kerberos one of those (the network,
/// LDAP, the domain controller away). With [`no_answer`], the only places that
/// read the error text; [`poll_domain`] retries on it only after a read with a
/// reused ticket, and [`failure_cause`] words it as a refused ticket only when
/// the check had one.
pub fn kerberos_retry_cause(error: &str) -> Option<&'static str> {
    // MIT Kerberos messages (krb5 error tables), as ldapsearch prints them.
    const CAUSES: [(&str, &str); 6] = [
        ("clock skew too great", "the domain controller refused the watch's ticket: the clock differs from the domain controller's"),
        ("ticket not yet valid", "the domain controller refused the watch's ticket: not yet valid (the clock moved)"),
        ("ticket expired", "the watch's ticket expired"),
        ("no kerberos credentials available", "the watch's ticket cache holds no usable ticket"),
        ("matching credential not found", "the watch's ticket cache holds no usable ticket"),
        ("credentials cache", "the watch's ticket cache cannot be read"),
    ];
    let error = error.to_ascii_lowercase();
    CAUSES.iter().find(|(text, _)| error.contains(text)).map(|(_, cause)| *cause)
}

/// One check of the change watch, unless it is off (then nothing is read):
/// `poll_with` connects and runs [`poll`] for the users; the users whose GPOs
/// changed are made due after a random wait, and the computer, if it changed,
/// is refreshed with `refresh` after one (`wait`). A failed check is logged
/// at debug, the next one retrying; checks that keep failing are said once
/// at warn ([`failed_checks_to_warn`]), so a blind watch does not go unseen.
pub fn watch_tick(
    sys: &Sys,
    shared: &Mutex<Watched>,
    poll_with: &mut dyn FnMut(&BTreeMap<u32, String>) -> Result<Polled>,
    wait: &mut dyn FnMut(Duration),
    refresh: &mut dyn FnMut(),
) {
    let native = watched(shared).settings.read(sys);
    let Some(minutes) = native.change_watch() else { return };
    // Users only while their policy is refreshed in the background.
    let users = if user_delay(&native, None, 0).is_some() { watched(shared).users.clone() } else { BTreeMap::new() };
    let polled = match poll_with(&users) {
        Ok(p) => p,
        Err(e) => {
            log::debug!("change watch: cannot reach the domain ({e:#}); trying again at the next check");
            let mut w = watched(shared);
            w.failed_checks += 1;
            if !w.said_failing && w.failed_checks >= failed_checks_to_warn(minutes) {
                w.said_failing = true;
                let error = format!("{e:#}");
                let cause = failure_cause(&e).map(|c| format!("{c}; ")).unwrap_or_default();
                log::warn!(
                    "change watch: the last {} checks could not read the domain, so changes in Group Policy are not seen until the next regular refresh ({cause}{error})",
                    w.failed_checks
                );
            }
            return;
        }
    };
    // A check skipped for a logon neither failed nor worked.
    if polled.machine.is_some() {
        let mut w = watched(shared);
        if w.said_failing {
            log::info!("change watch: reading the domain again after {} failed checks", w.failed_checks);
        }
        w.failed_checks = 0;
        w.said_failing = false;
    }
    let now = Instant::now();
    let machine_due = {
        let mut w = watched(shared);
        let user_key = |name: &String| rsop::key_for(&Principal::User { name: name.clone(), ccache: None });
        w.forget_others(&users.values().map(user_key).chain(["machine".to_owned()]).collect());
        for (uid, fp) in &polled.users {
            let Some(name) = users.get(uid) else { continue };
            if w.should_refresh(sys, name, &user_key(name), fp) {
                let jitter = watch_jitter(random());
                log::info!("change watch: Group Policy for {name} changed in the domain; refreshing it in {} seconds", jitter.as_secs());
                w.due.insert(*uid, now + jitter);
            }
        }
        polled.machine.as_deref().is_some_and(|fp| w.should_refresh(sys, "this computer", "machine", fp))
    };
    if machine_due {
        let jitter = watch_jitter(random());
        log::info!("change watch: Group Policy for this computer changed in the domain; refreshing it in {} seconds", jitter.as_secs());
        wait(jitter);
        refresh();
    }
}

/// How often the user refresh looks at who is logged on.
const USER_POLL: Duration = Duration::from_secs(60);
/// How long a user refresh waits for the refresh lock (a machine refresh).
const USER_LOCK_WAIT_SECS: u64 = 600;
/// A refresh that gave way to a logon is due again after this.
const YIELD_RETRY: Duration = Duration::from_secs(120);
/// A uid that is no domain user, or could not be looked up, is looked up again
/// after this, doubled each time up to [`LOOKUP_RETRY_MAX`].
const LOOKUP_RETRY: Duration = Duration::from_secs(5 * 60);
const LOOKUP_RETRY_MAX: Duration = Duration::from_secs(60 * 60);

/// What the refresh knows of a logged-on uid.
#[derive(Debug, Default)]
pub struct Known {
    /// The domain user; `None` when the uid is not one (or the lookup failed).
    user: Option<UserInfo>,
    /// When to look a uid that is not (yet) a domain user up again.
    retry: Option<Instant>,
    backoff: Duration,
    looked_up: bool,
}

impl Known {
    fn needs_lookup(&self, now: Instant) -> bool {
        !self.looked_up || self.retry.is_some_and(|t| t <= now)
    }

    fn record(&mut self, uid: u32, found: Result<Option<UserInfo>>, now: Instant) {
        self.looked_up = true;
        match found {
            Ok(Some(u)) => {
                *self = Known { user: Some(u), looked_up: true, ..Default::default() };
                return;
            }
            Ok(None) => {}
            Err(e) => log::warn!("cannot tell whether uid {uid} is a domain user ({e:#}); asking again later"),
        }
        self.user = None;
        self.backoff = (self.backoff * 2).clamp(LOOKUP_RETRY, LOOKUP_RETRY_MAX);
        self.retry = Some(now + self.backoff);
    }
}

/// When each logged-on user's next background refresh is due, by uid.
#[derive(Debug, Default)]
pub struct UserSchedule {
    due: BTreeMap<u32, Instant>,
}

impl UserSchedule {
    /// Forgets the users who have no session left, schedules the ones seen for
    /// the first time `delay` from `now` (their logon has just applied their
    /// policy; `None`: no background refresh for them, asked again next time),
    /// and returns the users that are due, longest overdue first.
    pub fn tick(&mut self, now: Instant, present: &BTreeSet<u32>, mut delay: impl FnMut(u32) -> Option<Duration>) -> Vec<u32> {
        self.due.retain(|uid, _| present.contains(uid));
        for uid in present {
            if !self.due.contains_key(uid) {
                if let Some(d) = delay(*uid) {
                    self.due.insert(*uid, now + d);
                }
            }
        }
        let mut due: Vec<(Instant, u32)> = self.due.iter().filter(|(_, t)| **t <= now).map(|(u, t)| (*t, *u)).collect();
        due.sort();
        due.into_iter().map(|(_, u)| u).collect()
    }

    /// After a user's refresh (or a skipped one): the next one `delay` from `now`.
    pub fn done(&mut self, uid: u32, now: Instant, delay: Option<Duration>) {
        match delay {
            Some(d) => {
                self.due.insert(uid, now + d);
            }
            None => {
                self.due.remove(&uid);
            }
        }
    }

    /// Makes a scheduled user's refresh due at `at` if that is sooner (the
    /// change watch saw their GPOs change).
    pub fn bring_forward(&mut self, uid: u32, at: Instant) {
        if let Some(t) = self.due.get_mut(&uid) {
            *t = (*t).min(at);
        }
    }

    #[cfg(test)]
    pub fn next(&self, uid: u32) -> Option<Instant> {
        self.due.get(&uid).copied()
    }
}

/// The delay before `user`'s next background refresh (none for a uid that is
/// not a domain user).
fn delay_for(sys: &Sys, machine: &NativeSettings, user: Option<&UserInfo>) -> Option<Duration> {
    let user = user?;
    let key = rsop::key_for(&Principal::User { name: user.name.clone(), ccache: None });
    let own = rsop::load(sys, &key).ok().flatten().map(|r| r.native);
    user_delay(machine, own.as_ref(), random()).map(Duration::from_secs)
}

/// Between the change watch and the user refresh: the users the watch saw
/// change are brought forward in `schedule`, and the watch gets the users
/// `schedule` refreshes in the background (the others it does not poll).
pub fn share_with_watch(shared: &Mutex<Watched>, schedule: &mut UserSchedule, users: &BTreeMap<u32, Known>) {
    let mut w = watched(shared);
    for (uid, at) in std::mem::take(&mut w.due) {
        schedule.bring_forward(uid, at);
    }
    w.users = schedule.due.keys().filter_map(|uid| Some((*uid, users.get(uid)?.user.as_ref()?.name.clone()))).collect();
}

/// The background refresh of user policy (see the module).
fn user_refresh_loop(sys: &Sys, shared: &Mutex<Watched>) {
    let mut schedule = UserSchedule::default();
    // uid -> the domain user, looked up when first seen and before each refresh.
    let mut users: BTreeMap<u32, Known> = BTreeMap::new();
    loop {
        std::thread::sleep(USER_POLL);
        share_with_watch(shared, &mut schedule, &users);
        user_tick(sys, &mut schedule, &mut users, &mut |user| {
            let r = crate::update_user_background(sys, user, USER_LOCK_WAIT_SECS)?;
            let errors = r.errors.len() + r.extensions.iter().filter(|x| x.status == crate::cse::CseStatus::Error).count();
            log::info!("user policy refresh for {}: {} GPO(s) applied, {errors} error(s)", user.name, r.applied.len());
            Ok(())
        });
    }
}

/// One look at who is logged on: refreshes the users that are due with
/// `refresh`, one after the other (each takes the refresh lock on its own, so
/// a logon waiting for it gets it in between). A failure, even a panic, is
/// logged, and the next user's turn comes all the same; a refresh that gave
/// way to a logon is due again in two minutes; a lookup that failed is tried
/// again later.
pub fn user_tick(sys: &Sys, schedule: &mut UserSchedule, users: &mut BTreeMap<u32, Known>, refresh: &mut dyn FnMut(&UserInfo) -> Result<()>) {
    let present = match crate::sessions::logged_on_uids(sys) {
        Ok(p) => p,
        Err(e) => {
            log::debug!("cannot read logind's sessions ({e}); no background refresh of user policy now");
            return;
        }
    };
    users.retain(|uid, _| present.contains(uid));
    // A user refresh stops on a computer's result it cannot read: those due wait
    // for the computer refresh that replaces it, which the other loops see to.
    let mut machine = match rsop::load(sys, "machine") {
        Ok(r) => r.map(|r| r.native).unwrap_or_default(),
        Err(e) => {
            log::debug!("no background refresh of user policy now: {e:#}");
            return;
        }
    };
    let now = Instant::now();
    let due = schedule.tick(now, &present, |uid| {
        let known = users.entry(uid).or_default();
        if known.needs_lookup(now) {
            known.record(uid, crate::pam::domain_user(sys, uid), now);
        }
        let delay = delay_for(sys, &machine, known.user.as_ref());
        if let (Some(u), Some(d)) = (known.user.as_ref(), delay) {
            log::info!("{} is logged on: next background refresh of their policy in {} minutes", u.name, d.as_secs() / 60);
        }
        delay
    });
    for uid in due {
        // Looked up again: the name may have changed, the account may be gone.
        let found = crate::pam::domain_user(sys, uid);
        let failed = found.is_err();
        let known = users.entry(uid).or_default();
        known.record(uid, found, Instant::now());
        let (user, backoff) = (known.user.clone(), known.backoff);
        let mut again = failed.then_some(backoff);
        if let Some(u) = user.as_ref().filter(|u| delay_for(sys, &machine, Some(u)).is_some()) {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| refresh(u))) {
                Ok(Ok(())) => {}
                Ok(Err(e)) if e.downcast_ref::<crate::engine::Yielded>().is_some() => {
                    log::info!("background refresh of {}'s policy {e}; again in {} minutes", u.name, YIELD_RETRY.as_secs() / 60);
                    again = Some(YIELD_RETRY);
                }
                Ok(Err(e)) => log::warn!("user policy for {} not refreshed: {e:#}", u.name),
                Err(p) => log::error!("user policy refresh for {} failed ({}); going on with the others", u.name, panic_text(&*p)),
            }
        }
        // The user's own RSOP may have changed the interval.
        if let Ok(r) = rsop::load(sys, "machine") {
            machine = r.map(|r| r.native).unwrap_or_default();
        }
        schedule.done(uid, Instant::now(), again.or_else(|| delay_for(sys, &machine, user.as_ref())));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sys::testing;

    /// rsop-newer-refresh: the daemon names the results a newer lgp saved once,
    /// at start; a damaged or current one is not named (a cache, rebuilt).
    #[test]
    fn the_daemon_names_results_a_newer_lgp_saved() {
        let (_d, sys, _fake) = testing::sys();
        assert_eq!(newer_results_notice(&sys), None);
        let newer = format!(r#"{{"schema_version": {}, "a_newer_field": true}}"#, rsop::SCHEMA_VERSION + 1);
        sys.write_file("/var/lib/lgp/rsop/user-jdoe.json", newer.as_bytes(), 0o644).unwrap();
        sys.write_file("/var/lib/lgp/rsop/machine.json", newer.as_bytes(), 0o644).unwrap();
        sys.write_file("/var/lib/lgp/rsop/user-broken.json", b"{", 0o644).unwrap();
        let notice = newer_results_notice(&sys).unwrap();
        assert!(notice.starts_with("results saved by a newer lgp: /var/lib/lgp/rsop/machine.json, /var/lib/lgp/rsop/user-jdoe.json. Until"), "{notice}");
        assert!(!notice.contains("user-broken"), "{notice}");
    }

    #[test]
    fn delays() {
        assert_eq!(next_delay(None, Some(0), 12345), 90 * 60);
        let d = next_delay(None, None, 7);
        assert!((90 * 60..=120 * 60).contains(&d));
        assert_eq!(next_delay(Some(0), Some(0), 1), 60);
        assert_eq!(next_delay(Some(30), Some(10), 601), 30 * 60);
    }

    #[test]
    fn user_delays() {
        let none = NativeSettings::default();
        // Default: 90 minutes plus up to 30.
        for r in [0, 1, 1799, 1800, 1801, u64::MAX] {
            let d = user_delay(&none, None, r).unwrap();
            assert!((90 * 60..=120 * 60).contains(&d), "{d}");
        }
        assert_eq!(user_delay(&none, None, 0), Some(90 * 60));
        assert_eq!(user_delay(&none, None, 1800), Some(120 * 60));
        // The Windows user setting from the user's GPOs.
        let windows = NativeSettings { refresh_minutes: Some(20), refresh_offset_minutes: Some(0), ..Default::default() };
        assert_eq!(user_delay(&none, Some(&windows), 99), Some(20 * 60));
        // lgp's computer setting wins over it.
        let linux = NativeSettings { user_refresh_minutes: Some(45), user_refresh_offset_minutes: Some(5), ..Default::default() };
        assert_eq!(user_delay(&linux, Some(&windows), 300), Some(50 * 60));
        assert_eq!(user_delay(&linux, Some(&windows), 301), Some(45 * 60));
        // Off: the Linux policy disabled, or background refresh turned off.
        assert_eq!(user_delay(&NativeSettings { user_refresh_disabled: true, ..Default::default() }, Some(&windows), 1), None);
        assert_eq!(user_delay(&NativeSettings { background_refresh_disabled: true, ..linux }, None, 1), None);
    }

    #[test]
    fn schedule_follows_who_is_logged_on() {
        let mut s = UserSchedule::default();
        let t0 = Instant::now();
        let min = Duration::from_secs(60);
        let set = |v: &[u32]| v.iter().copied().collect::<BTreeSet<u32>>();
        // First seen: scheduled, not refreshed (the logon just did it); 2000 is no domain user.
        let delay = |uid: u32| (uid != 2000).then_some(90 * min);
        assert!(s.tick(t0, &set(&[1500, 1600, 2000]), delay).is_empty());
        assert_eq!(s.next(1500), Some(t0 + 90 * min));
        assert_eq!(s.next(2000), None);
        assert!(s.tick(t0 + 89 * min, &set(&[1500, 1600]), delay).is_empty());
        // 1600 logs off before it is due: forgotten; back later, a new 90 minutes.
        assert_eq!(s.tick(t0 + 91 * min, &set(&[1500]), delay), vec![1500]);
        s.done(1500, t0 + 91 * min, Some(95 * min));
        assert!(s.tick(t0 + 100 * min, &set(&[1500, 1600]), delay).is_empty());
        assert_eq!(s.next(1600), Some(t0 + 190 * min));
        // Both due: longest overdue first.
        assert_eq!(s.tick(t0 + 200 * min, &set(&[1500, 1600]), delay), vec![1500, 1600]);
        // Refresh turned off: no longer scheduled until it is on again.
        s.done(1500, t0 + 200 * min, None);
        assert_eq!(s.tick(t0 + 201 * min, &set(&[1500]), |_| None), Vec::<u32>::new());
        assert_eq!(s.next(1500), None);
        s.tick(t0 + 202 * min, &set(&[1500]), delay);
        assert_eq!(s.next(1500), Some(t0 + 292 * min));
    }

    fn logind(sys: &Sys, id: &str, uid: u32, class: &str, state: &str) {
        sys.write_file(format!("/run/systemd/sessions/{id}"), format!("UID={uid}\nUSER=u{uid}\nSTATE={state}\nCLASS={class}\n").as_bytes(), 0o644).unwrap();
    }

    /// SSSD knows these users, and the system resolves their uids to them.
    fn domain_users(fake: &testing::FakeRunner, users: &[(u32, &str)]) {
        for (uid, name) in users {
            let line = format!("{name}:*:{uid}:{uid}::/home/{name}:/bin/bash\n");
            fake.respond(&format!("getent -s sss passwd {uid}"), 0, &line);
            fake.respond(&format!("getent passwd {uid}"), 0, &line);
        }
    }

    /// A lookup that failed (SSSD not answering) is not taken for "no domain
    /// user" for the rest of the session: it is tried again, less and less often.
    #[test]
    fn failed_lookups_are_tried_again() {
        let (_d, sys, fake) = testing::sys();
        logind(&sys, "2", 1500, "user", "active");
        fake.respond("getent -s sss passwd 1500", 1, "");
        let (mut s, mut users) = (UserSchedule::default(), BTreeMap::new());
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert!(s.next(1500).is_none() && users[&1500].user.is_none());
        let first = users[&1500].retry.unwrap();
        assert!(first > Instant::now() + Duration::from_secs(4 * 60));
        // Not before the retry is due.
        domain_users(&fake, &[(1500, "jdoe")]);
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert!(s.next(1500).is_none());
        // Due, and failing again: twice the wait.
        fake.respond("getent -s sss passwd 1500", 1, "");
        users.get_mut(&1500).unwrap().retry = Some(Instant::now() - Duration::from_secs(1));
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert_eq!(users[&1500].backoff, 2 * LOOKUP_RETRY);
        // SSSD answers: scheduled.
        domain_users(&fake, &[(1500, "jdoe")]);
        users.get_mut(&1500).unwrap().retry = Some(Instant::now() - Duration::from_secs(1));
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert!(s.next(1500).is_some() && users[&1500].user.is_some());
        // Failing right before a refresh: no refresh, tried again after the wait.
        fake.respond("getent -s sss passwd 1500", 1, "");
        s.due.values_mut().for_each(|t| *t = Instant::now() - Duration::from_secs(1));
        let mut refreshed = 0;
        user_tick(&sys, &mut s, &mut users, &mut |_| {
            refreshed += 1;
            Ok(())
        });
        assert_eq!(refreshed, 0);
        let next = s.next(1500).unwrap();
        assert!(next > Instant::now() + Duration::from_secs(4 * 60) && next < Instant::now() + Duration::from_secs(6 * 60));
    }

    /// A refresh that panics is logged and the next user's goes on; one that
    /// gave way to a logon is due again in two minutes.
    #[test]
    fn a_panic_or_a_logon_does_not_stop_the_others() {
        let (_d, sys, fake) = testing::sys();
        domain_users(&fake, &[(1500, "jdoe"), (1600, "asmith"), (1700, "bob")]);
        logind(&sys, "2", 1500, "user", "active");
        logind(&sys, "3", 1600, "user", "active");
        logind(&sys, "4", 1700, "user", "active");
        let (mut s, mut users) = (UserSchedule::default(), BTreeMap::new());
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        s.due.values_mut().for_each(|t| *t = Instant::now() - Duration::from_secs(1));
        let mut refreshed = Vec::new();
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            match u.name.as_str() {
                "jdoe" => panic!("a bug"),
                "asmith" => Err(crate::engine::Yielded.into()),
                _ => Ok(()),
            }
        });
        assert_eq!(refreshed, ["jdoe", "asmith", "bob"]);
        let soon = Instant::now() + Duration::from_secs(3 * 60);
        assert!(s.next(1500).unwrap() > soon, "jdoe: the usual interval");
        assert!(s.next(1600).unwrap() < soon, "asmith: again shortly");
        assert!(s.next(1700).unwrap() > soon);
    }

    #[test]
    fn a_thread_that_stops_is_started_again() {
        let mut calls = 0;
        let runs = supervise("test", Duration::ZERO, Some(3), || {
            calls += 1;
            if calls < 3 {
                panic!("run {calls}");
            }
        });
        assert_eq!((runs, calls), (3, 3));
        assert_eq!(panic_text(&*std::panic::catch_unwind(|| panic!("x {}", 1)).unwrap_err()), "x 1");
    }

    /// Domain users with an open session are refreshed when due; local
    /// accounts, closing and background sessions are not; one user's failure
    /// does not stop the next.
    #[test]
    fn only_logged_on_domain_users_are_refreshed() {
        let (_d, sys, fake) = testing::sys();
        sys.write_file("/etc/passwd", b"admin:x:1000:1000::/home/admin:/bin/bash\n", 0o644).unwrap();
        domain_users(&fake, &[(1000, "admin"), (1500, "jdoe"), (1600, "asmith"), (1700, "bob"), (1800, "carol")]);
        logind(&sys, "1", 1000, "user", "active");
        logind(&sys, "2", 1500, "user", "online");
        logind(&sys, "3", 1600, "user", "active");
        logind(&sys, "4", 1700, "user", "closing");
        logind(&sys, "c5", 1800, "background", "active");
        let (mut s, mut users) = (UserSchedule::default(), BTreeMap::new());
        let mut refreshed: Vec<String> = Vec::new();
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            Ok(())
        });
        assert!(refreshed.is_empty(), "the logon refreshed them");
        assert_eq!(s.due.keys().copied().collect::<Vec<_>>(), vec![1500, 1600]);
        // Due now (as after 90 minutes); jdoe's refresh fails.
        let past = Instant::now() - Duration::from_secs(1);
        s.due.values_mut().for_each(|t| *t = past);
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            match u.name.as_str() {
                "jdoe" => anyhow::bail!("domain controller unreachable"),
                _ => Ok(()),
            }
        });
        assert_eq!(refreshed, ["jdoe", "asmith"]);
        for uid in [1500, 1600] {
            assert!(s.next(uid).unwrap() > Instant::now() + Duration::from_secs(89 * 60), "{uid} not rescheduled");
        }
        // Logged off: forgotten.
        std::fs::remove_file(sys.path("/run/systemd/sessions/3")).unwrap();
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert_eq!(s.due.keys().copied().collect::<Vec<_>>(), vec![1500]);
        assert!(!users.contains_key(&1600));
    }

    // ---------------------------------------------------------------- change watch

    use crate::engine::Engine;
    use crate::source::testing::Fixture;
    use crate::source::Snapshot;
    use lgp_core::gplink::GpLink;
    use lgp_core::gpo::Gpo;
    use lgp_core::resolve::{Som, SomKind};
    use lgp_core::sid::{Sid, AUTHENTICATED_USERS};

    const DOMAIN: &str = "DC=corp,DC=example,DC=com";
    const LINUX_OU: &str = "OU=Linux,DC=corp,DC=example,DC=com";

    fn link(guid: &str) -> GpLink {
        GpLink { gpo_dn: format!("CN={guid},CN=Policies,CN=System,{DOMAIN}"), guid: guid.into(), options: 0 }
    }

    /// A domain with "Default Domain Policy" {A} on the domain and "Linux
    /// Baseline" {B} on the Linux OU.
    fn domain() -> Snapshot {
        let gpo = |guid: &str, name: &str| (guid.to_owned(), Gpo { guid: guid.into(), display_name: name.into(), version: 1, ..Default::default() });
        Snapshot {
            dc: "dc1.corp.example.com".into(),
            principal_dn: format!("CN=LINUX01,{LINUX_OU}"),
            sids: vec![Sid::well_known(AUTHENTICATED_USERS)],
            soms: vec![
                Som { dn: DOMAIN.into(), kind: SomKind::Domain, links: vec![link("{A}")], block_inheritance: false },
                Som { dn: LINUX_OU.into(), kind: SomKind::Ou, links: vec![link("{B}")], block_inheritance: false },
            ],
            gpos: [gpo("{A}", "Default Domain Policy"), gpo("{B}", "Linux Baseline")].into_iter().collect(),
            ..Default::default()
        }
    }

    fn refresh_machine_from(sys: &Sys, src: &Fixture) {
        Engine::new(sys, None).refresh(Some(src), &Principal::Machine, None, vec![]).unwrap();
    }

    fn refresh_user_from(sys: &Sys, src: &Fixture, name: &str, uid: u32) {
        let user = UserInfo { name: name.into(), uid, gid: uid, home: format!("/home/{name}") };
        Engine::new(sys, None).refresh(Some(src), &Principal::User { name: name.into(), ccache: None }, Some(&user), vec![]).unwrap();
    }

    /// What a [`watch_tick`] did, in order: `wait <seconds>` and `refresh`.
    fn tick(sys: &Sys, shared: &Mutex<Watched>, src: &dyn PolicySource) -> Vec<String> {
        tick_with(sys, shared, src, &|| {})
    }

    /// [`tick`], whose refresh of the computer runs `refresh` too.
    fn tick_with(sys: &Sys, shared: &Mutex<Watched>, src: &dyn PolicySource, refresh: &dyn Fn()) -> Vec<String> {
        let events = std::cell::RefCell::new(Vec::new());
        watch_tick(sys, shared, &mut |users| poll(sys, src, users), &mut |d| events.borrow_mut().push(format!("wait {}", d.as_secs())), &mut || {
            events.borrow_mut().push("refresh".into());
            refresh();
        });
        events.into_inner()
    }

    fn waited_then_refreshed(events: &[String]) -> bool {
        matches!(events, [w, r] if r == "refresh" && w.strip_prefix("wait ").and_then(|s| s.parse::<u64>().ok()).is_some_and(|s| s <= 120))
    }

    #[test]
    fn the_watch_rule_and_its_jitter() {
        assert!(!watch_due(Some("0123456789abcdef"), "0123456789abcdef"));
        assert!(watch_due(Some("0123456789abcdef"), "fedcba9876543210"));
        assert!(watch_due(None, "0123456789abcdef"), "never refreshed online: refresh");
        // AC6: 0 to 120 seconds, both ends included.
        assert_eq!(watch_jitter(0), Duration::ZERO);
        assert_eq!(watch_jitter(120), WATCH_JITTER_MAX);
        assert_eq!(watch_jitter(121), Duration::ZERO);
        for r in [1, 7, 119, 1_000_003, u64::MAX, random(), random()] {
            assert!(watch_jitter(r) <= Duration::from_secs(120), "{r}");
        }
    }

    /// AC4: Not Configured = every 5 minutes, Enabled = its interval, Disabled
    /// or "Turn off background refresh of Group Policy" = off.
    #[test]
    fn the_watch_interval_follows_the_policies() {
        let n = |m: Option<u32>, disabled: bool, bg_off: bool| NativeSettings {
            change_watch_minutes: m,
            change_watch_disabled: disabled,
            background_refresh_disabled: bg_off,
            ..Default::default()
        };
        assert_eq!(n(None, false, false).change_watch(), Some(5));
        assert_eq!(n(Some(15), false, false).change_watch(), Some(15));
        assert_eq!(n(Some(0), false, false).change_watch(), Some(1));
        assert_eq!(n(Some(5000), false, false).change_watch(), Some(1440));
        assert_eq!(n(None, true, false).change_watch(), None);
        assert_eq!(n(Some(15), false, true).change_watch(), None);
    }

    /// AC1, AC2, AC6: an unchanged directory refreshes nothing; a GPO edited,
    /// a link added or removed, Block Inheritance or a GPO's flags changed
    /// refresh the computer, after the random wait; once refreshed, quiet again.
    #[test]
    fn a_change_in_the_computers_gpos_refreshes_it_after_the_jitter() {
        let (_d, sys, _fake) = testing::sys();
        let shared = Mutex::new(Watched::default());
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        let saved = rsop::load(&sys, "machine").unwrap().unwrap().watch_fingerprint;
        assert!(saved.is_some());
        assert_eq!(poll(&sys, &src, &BTreeMap::new()).unwrap().machine, saved, "AC1: the poll reads what the refresh saved");
        assert!(tick(&sys, &shared, &src).is_empty(), "AC1: nothing changed, nothing ran");

        type Change = (&'static str, fn(&mut Snapshot));
        let changes: Vec<Change> = vec![
            ("versionNumber", |s| s.gpos.get_mut("{B}").unwrap().version = 2),
            ("new link", |s| s.soms[1].links.push(link("{C}"))),
            ("removed link", |s| s.soms[0].links.clear()),
            ("gPOptions", |s| s.soms[1].block_inheritance = true),
            ("flags", |s| s.gpos.get_mut("{A}").unwrap().flags = 2),
        ];
        for (what, change) in changes {
            change(&mut src.snap);
            let events = tick(&sys, &shared, &src);
            assert!(waited_then_refreshed(&events), "{what}: {events:?}");
            // The refresh saves what it applied; the next check is quiet.
            refresh_machine_from(&sys, &src);
            assert!(tick(&sys, &shared, &src).is_empty(), "{what}: refreshed again");
        }
        assert!(watched(&shared).due.is_empty(), "no user is due");
    }

    /// AC3: a change in one logged-on user's GPOs makes only that user due,
    /// within the jitter, and the refresh runs in the user refresh's own tick.
    #[test]
    fn a_change_in_a_users_gpos_makes_only_that_user_due() {
        let (_d, sys, fake) = testing::sys();
        domain_users(&fake, &[(1500, "jdoe"), (1600, "asmith")]);
        logind(&sys, "2", 1500, "user", "active");
        logind(&sys, "3", 1600, "user", "active");
        let staff = |name: &str| Snapshot { principal_dn: format!("CN={name},OU=Staff,{DOMAIN}"), ..domain() };
        let mut src = Fixture::new(&sys, domain());
        src.users.insert("jdoe".into(), staff("jdoe"));
        src.users.insert("asmith".into(), staff("asmith"));
        refresh_machine_from(&sys, &src);
        refresh_user_from(&sys, &src, "jdoe", 1500);
        refresh_user_from(&sys, &src, "asmith", 1600);

        // The user refresh schedules both (90 minutes away) and shares them with the watch.
        let shared = Mutex::new(Watched::default());
        let (mut s, mut users) = (UserSchedule::default(), BTreeMap::new());
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        share_with_watch(&shared, &mut s, &users);
        assert_eq!(watched(&shared).users, BTreeMap::from([(1500, "jdoe".to_owned()), (1600, "asmith".to_owned())]));
        assert!(tick(&sys, &shared, &src).is_empty());
        assert!(watched(&shared).due.is_empty());

        // jdoe's GPO is edited: jdoe is due within two minutes; asmith and the computer are not.
        src.users.get_mut("jdoe").unwrap().gpos.get_mut("{B}").unwrap().version = 2;
        let before = Instant::now();
        assert!(tick(&sys, &shared, &src).is_empty(), "the computer is not refreshed");
        let due: Vec<(u32, Instant)> = watched(&shared).due.iter().map(|(u, t)| (*u, *t)).collect();
        assert_eq!(due.iter().map(|(u, _)| *u).collect::<Vec<_>>(), vec![1500]);
        assert!(due[0].1 >= before && due[0].1 <= Instant::now() + WATCH_JITTER_MAX);

        share_with_watch(&shared, &mut s, &users);
        assert!(watched(&shared).due.is_empty(), "handed over");
        assert!(s.next(1500).unwrap() <= Instant::now() + WATCH_JITTER_MAX);
        assert!(s.next(1600).unwrap() > Instant::now() + Duration::from_secs(89 * 60));
        // When it is due, the normal user refresh runs it (and only it).
        s.due.insert(1500, Instant::now() - Duration::from_secs(1));
        let mut refreshed = Vec::new();
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            Ok(())
        });
        assert_eq!(refreshed, ["jdoe"]);
        assert!(s.next(1500).unwrap() > Instant::now() + Duration::from_secs(89 * 60), "back to the usual interval");
    }

    /// Under loopback a user's GPOs come from the computer's chain too: a
    /// change there makes the user due as well.
    #[test]
    fn under_loopback_the_computers_chain_counts_for_users() {
        let (_d, sys, _fake) = testing::sys();
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        let mut machine = rsop::load(&sys, "machine").unwrap().unwrap();
        machine.native.loopback_mode = Some(1);
        rsop::save(&sys, "machine", &machine).unwrap();
        refresh_user_from(&sys, &src, "jdoe", 1500);
        let shared = Mutex::new(Watched::default());
        watched(&shared).users.insert(1500, "jdoe".into());
        assert!(tick(&sys, &shared, &src).is_empty() && watched(&shared).due.is_empty(), "the saved fingerprint has both chains");
        src.snap.gpos.get_mut("{B}").unwrap().version = 2;
        assert!(waited_then_refreshed(&tick(&sys, &shared, &src)));
        assert_eq!(watched(&shared).due.keys().copied().collect::<Vec<_>>(), vec![1500]);
    }

    /// A refresh the watch started that cannot finish online (SYSVOL fails,
    /// the cached refresh keeps the old fingerprint) is not started again at
    /// every check: once per change in the directory.
    #[test]
    fn a_refresh_that_cannot_finish_online_is_started_once() {
        let (_d, sys, _fake) = testing::sys();
        let shared = Mutex::new(Watched::default());
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        let before = rsop::load(&sys, "machine").unwrap().unwrap().watch_fingerprint;
        src.snap.gpos.get_mut("{B}").unwrap().version = 2;
        let broken = Fixture { fail: true, ..Fixture::new(&sys, src.snap.clone()) };
        let failing = || refresh_machine_from(&sys, &broken);
        assert!(waited_then_refreshed(&tick_with(&sys, &shared, &src, &failing)));
        assert_eq!(rsop::load(&sys, "machine").unwrap().unwrap().watch_fingerprint, before, "the offline refresh kept the old one");
        for _ in 0..3 {
            assert!(tick_with(&sys, &shared, &src, &failing).is_empty(), "started again for the same directory");
        }
        // Another change: one more try.
        src.snap.gpos.get_mut("{A}").unwrap().version = 2;
        assert!(waited_then_refreshed(&tick_with(&sys, &shared, &src, &failing)));
        assert!(tick_with(&sys, &shared, &src, &failing).is_empty());
        // The regular refresh gets through: quiet, and a later change is seen.
        refresh_machine_from(&sys, &src);
        assert!(tick(&sys, &shared, &src).is_empty());
        assert!(watched(&shared).triggered.is_empty());
        src.snap.gpos.get_mut("{A}").unwrap().version = 3;
        assert!(waited_then_refreshed(&tick(&sys, &shared, &src)));
    }

    /// A logon reads the user's GPOs with the user's own ticket, which may not
    /// read a GPO the computer can (a GPC without Read for the user,
    /// MS16-072): the watch, reading with the computer's, takes its first read
    /// as the baseline instead of refreshing right after the logon.
    #[test]
    fn a_gpo_only_the_computer_can_read_does_not_refresh_after_a_logon() {
        let (_d, sys, _fake) = testing::sys();
        let shared = Mutex::new(Watched::default());
        watched(&shared).users.insert(1500, "jdoe".into());
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        let mut users_view = domain();
        users_view.gpos.remove("{B}");
        let logon = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let principal = Principal::User { name: "jdoe".into(), ccache: Some("FILE:/tmp/krb5cc_1500".into()) };
        let r = Engine::new(&sys, None).refresh(Some(&Fixture::new(&sys, users_view)), &principal, Some(&logon), vec![]).unwrap();
        assert!(r.watch_user_ticket);
        assert_ne!(r.watch_fingerprint, poll(&sys, &src, &watched(&shared).users).unwrap().users.get(&1500).cloned());

        for _ in 0..3 {
            assert!(tick(&sys, &shared, &src).is_empty());
            assert!(watched(&shared).due.is_empty(), "refreshed after the logon for nothing");
        }
        // A real change is still seen.
        src.snap.gpos.get_mut("{A}").unwrap().version = 2;
        refresh_machine_from(&sys, &src);
        tick(&sys, &shared, &src);
        assert_eq!(watched(&shared).due.keys().copied().collect::<Vec<_>>(), vec![1500]);
        // The background refresh reads with the computer's ticket: compared as usual.
        watched(&shared).due.clear();
        refresh_user_from(&sys, &src, "jdoe", 1500);
        assert!(!rsop::load(&sys, "user-jdoe").unwrap().unwrap().watch_user_ticket);
        tick(&sys, &shared, &src);
        assert!(watched(&shared).due.is_empty() && watched(&shared).baselines.is_empty());
    }

    /// The watch sleeps a minute at a time, so a shorter interval or Disabled
    /// takes effect within about a minute.
    #[test]
    fn the_watch_sleeps_in_steps_and_follows_a_new_interval() {
        assert_eq!(watch_wait(Duration::ZERO, Some(5)), Some(WATCH_STEP));
        assert_eq!(watch_wait(Duration::from_secs(270), Some(5)), Some(Duration::from_secs(30)));
        assert_eq!(watch_wait(Duration::from_secs(300), Some(5)), None);
        assert_eq!(watch_wait(Duration::ZERO, None), Some(WATCH_STEP));
        // Checks (seconds) over `until`, with the interval `policy` says at each moment.
        let checks = |policy: &dyn Fn(u64) -> Option<u32>, until: u64| {
            let (mut t, mut since, mut at) = (0, 0, Vec::new());
            while t < until {
                match watch_wait(Duration::from_secs(t - since), policy(t)) {
                    Some(step) => {
                        assert!(step <= WATCH_STEP && !step.is_zero());
                        t += step.as_secs();
                    }
                    None => {
                        at.push(t);
                        since = t;
                    }
                }
            }
            at
        };
        assert_eq!(checks(&|_| Some(5), 960), [300, 600, 900]);
        assert_eq!(checks(&|t| (t < 420).then_some(5), 1800), [300], "Disabled after 7 minutes");
        let shorter = checks(&|t| Some(if t < 150 { 15 } else { 1 }), 400);
        assert!(shorter[0] <= 150 + 60, "15 minutes, then 1 from 2.5 minutes: {shorter:?}");
        assert!(shorter.windows(2).all(|w| w[1] - w[0] == 60), "{shorter:?}");
    }

    /// A domain where the poll on the domain works: lgp.toml, a computer
    /// refresh from "dc1" in site HQ, a valid ticket, `adcli info` answering
    /// "dc9" in site Branch. Returns the computer's account search.
    fn polled_domain(sys: &Sys, fake: &crate::sys::testing::FakeRunner, extra_config: &str) -> String {
        let config = format!(
            "domain = \"corp.example.com\"\nrealm = \"CORP.EXAMPLE.COM\"\ncomputer_account = \"LINUX01$\"\nkeytab = \"/etc/krb5.keytab\"\n{extra_config}"
        );
        sys.write_file(crate::config::CONFIG_PATH, config.as_bytes(), 0o644).unwrap();
        refresh_machine_from(sys, &Fixture::new(sys, Snapshot { site: Some("HQ".into()), ..domain() }));
        let expires = chrono::Local::now() + chrono::Duration::hours(9);
        fake.respond("klist -s", 0, "");
        fake.respond("klist -c", 0, &format!("{0}  {0}  krbtgt/CORP.EXAMPLE.COM@CORP.EXAMPLE.COM\n", expires.format("%m/%d/%y %H:%M:%S")));
        fake.respond("adcli info", 0, "domain-name = corp.example.com\ndomain-controller = dc9.corp.example.com\ncomputer-site = Branch\n");
        // Any other search: the rootDSE (and SOMs without links).
        fake.respond(
            "ldapsearch",
            0,
            "dn: \ndefaultNamingContext: DC=corp,DC=example,DC=com\nconfigurationNamingContext: CN=Configuration,DC=corp,DC=example,DC=com\n",
        );
        let computer = "ldapsearch -LLL -o ldif-wrap=no -o nettimeout=20 -l 20 -Q -N -Y GSSAPI -H ldap://dc1.corp.example.com -b \
                        DC=corp,DC=example,DC=com -s sub (&(objectCategory=computer)(sAMAccountName=LINUX01$))";
        fake.respond(computer, 0, &format!("dn: CN=LINUX01,{LINUX_OU}\n"));
        fake.log.lock().unwrap().clear();
        computer.to_owned()
    }

    /// The poll on the domain reuses a valid ticket in its own cache and the
    /// naming contexts it found, finds them again after a failure or an hour,
    /// and reads from the domain controller and site the last computer refresh used.
    #[test]
    fn the_poll_reuses_what_it_can() {
        let (_d, sys, fake) = testing::sys();
        let computer = polled_domain(&sys, &fake, "");
        let shared = Mutex::new(Watched::default());
        let none = BTreeMap::new();
        assert!(poll_domain(&sys, &shared, &none).unwrap().machine.is_some());
        assert!(poll_domain(&sys, &shared, &none).unwrap().machine.is_some());
        let ran = |p: &str| fake.commands().iter().filter(|c| c.starts_with(p)).count();
        assert_eq!((ran("adcli info"), ran("kinit"), ran(&computer)), (1, 0, 2), "found once, the ticket reused: {:?}", fake.commands());
        assert!(fake.commands().iter().all(|c| !c.contains("machine.ccache")), "the refreshes' cache untouched");
        assert!(fake.commands().iter().any(|c| c.contains("-b CN=HQ,CN=Sites,CN=Configuration")), "the refresh's site");
        assert!(!fake.commands().iter().any(|c| c.contains("CN=Branch")));
        // The domain controller fails (and dc9, which a discovery then finds,
        // knows no LINUX01): found again at the next poll.
        fake.respond(&computer, 1, "");
        assert!(poll_domain(&sys, &shared, &none).is_err());
        assert!(watched(&shared).connection.is_none());
        assert_eq!(ran("adcli info"), 2);
        fake.respond(&computer, 0, &format!("dn: CN=LINUX01,{LINUX_OU}\n"));
        assert!(poll_domain(&sys, &shared, &none).is_ok());
        assert_eq!(ran("adcli info"), 3);
        // An hour later: found again.
        let hour_ago = Instant::now().checked_sub(WATCH_REDISCOVER).unwrap();
        watched(&shared).connection.as_mut().unwrap().at = hour_ago;
        assert!(poll_domain(&sys, &shared, &none).is_ok());
        assert_eq!(ran("adcli info"), 4);
        assert!(poll_domain(&sys, &shared, &none).is_ok());
        assert_eq!(ran("adcli info"), 4);
    }

    /// docs/LAB.md "Several domain controllers", row 3: the last computer
    /// refresh read from dc1, which then stopped. The watch reads from the
    /// domain controller a discovery finds (dc9), with the refresh's site,
    /// without trying dc1 at each poll, until a computer refresh names
    /// another; a discovery that finds dc1 again fails the poll.
    #[test]
    fn the_poll_reads_from_another_domain_controller_when_the_refreshs_is_away() {
        let (_d, sys, fake) = testing::sys();
        let computer = polled_domain(&sys, &fake, "");
        let on = |dc: &str| computer.replace("ldap://dc1.", &format!("ldap://{dc}."));
        fake.respond(&computer, 255, "ldap_sasl_interactive_bind: Can't contact LDAP server (-1)");
        fake.respond(&on("dc9"), 0, &format!("dn: CN=LINUX01,{LINUX_OU}\n"));
        let shared = Mutex::new(Watched::default());
        let none = BTreeMap::new();
        let ran = |p: &str| fake.commands().iter().filter(|c| c.starts_with(p)).count();

        assert!(poll_domain(&sys, &shared, &none).unwrap().machine.is_some());
        assert_eq!((ran(&computer), ran(&on("dc9"))), (1, 1), "{:?}", fake.commands());
        assert!(
            fake.commands().iter().any(|c| c.contains("ldap://dc9.") && c.contains("-b CN=HQ,CN=Sites,CN=Configuration")),
            "the refresh's site, read from dc9: {:?}",
            fake.commands()
        );
        // The next polls go to dc9 at once.
        assert!(poll_domain(&sys, &shared, &none).is_ok());
        assert!(poll_domain(&sys, &shared, &none).is_ok());
        assert_eq!((ran(&computer), ran(&on("dc9")), ran("adcli info")), (1, 3, 1), "one discovery: {:?}", fake.commands());

        // A computer refresh from dc2: the watch follows it.
        refresh_machine_from(&sys, &Fixture::new(&sys, Snapshot { dc: "dc2.corp.example.com".into(), site: Some("HQ".into()), ..domain() }));
        fake.respond(&on("dc2"), 0, &format!("dn: CN=LINUX01,{LINUX_OU}\n"));
        fake.log.lock().unwrap().clear();
        assert!(poll_domain(&sys, &shared, &none).is_ok());
        assert_eq!((ran(&on("dc2")), ran(&on("dc9"))), (1, 0), "{:?}", fake.commands());

        // The refresh's domain controller is the one discovery finds: no other to
        // read from, and it is not asked twice.
        fake.respond(&on("dc2"), 255, "ldap_sasl_interactive_bind: Can't contact LDAP server (-1)");
        fake.respond("adcli info", 0, "domain-name = corp.example.com\ndomain-controller = dc2.corp.example.com\ncomputer-site = HQ\n");
        fake.log.lock().unwrap().clear();
        assert!(poll_domain(&sys, &shared, &none).is_err());
        assert!(watched(&shared).connection.is_none());
        assert_eq!((ran(&on("dc2")), ran("adcli info")), (1, 1), "{:?}", fake.commands());
        // Found by that same poll (no connection kept): discovery is not asked twice.
        fake.log.lock().unwrap().clear();
        assert!(poll_domain(&sys, &shared, &none).is_err());
        assert_eq!((ran(&on("dc2")), ran("adcli info")), (1, 1), "{:?}", fake.commands());
    }

    /// The watch's log names a domain controller that answers nothing as not
    /// answering, and any other failure as what it is.
    #[test]
    fn the_watch_says_why_the_refreshs_domain_controller_failed() {
        assert!(no_answer("LDAP search of DC=corp on dc1 failed: ldap_sasl_interactive_bind: Can't contact LDAP server (-1)"));
        assert!(no_answer("LDAP search of DC=corp on dc1 failed: ldapsearch timed out after 30s"));
        assert!(!no_answer("LDAP search of DC=corp on dc1 failed: Insufficient access (50)"));
        assert!(!no_answer("LDAP search of DC=corp on dc1 failed: Referral (10)"));
    }

    /// A domain controller configured in lgp.toml wins, and a new one there
    /// is used at the next poll.
    #[test]
    fn the_poll_follows_the_configured_domain_controller() {
        let (_d, sys, fake) = testing::sys();
        polled_domain(&sys, &fake, "domain_controller = \"dc1.corp.example.com\"\n");
        let shared = Mutex::new(Watched::default());
        let none = BTreeMap::new();
        assert!(poll_domain(&sys, &shared, &none).is_ok());
        let config = std::fs::read_to_string(sys.path(crate::config::CONFIG_PATH)).unwrap();
        sys.write_file(crate::config::CONFIG_PATH, config.replace("dc1.", "dc2.").as_bytes(), 0o644).unwrap();
        fake.log.lock().unwrap().clear();
        let _ = poll_domain(&sys, &shared, &none);
        assert!(fake.ran("adcli info --domain-controller=dc2.corp.example.com"), "{:?}", fake.commands());
        let reads: Vec<String> = fake.commands().into_iter().filter(|c| c.starts_with("ldapsearch")).collect();
        assert!(!reads.is_empty() && reads.iter().all(|c| c.contains("ldap://dc2.corp.example.com")), "{reads:?}");
    }

    /// Issue #69 (docs/LAB.md row M5c): the configured domain controller is a
    /// preference. When it does not answer, the watch reads from the one
    /// discovery finds, with the refresh's site, and says so at debug only (a
    /// refresh warns); and does not ask it again while the failure is recorded.
    #[test]
    fn the_poll_falls_back_from_a_configured_domain_controller_that_does_not_answer() {
        let (_d, sys, fake) = testing::sys();
        let computer = polled_domain(&sys, &fake, "domain_controller = \"dc1.corp.example.com\"\n");
        fake.respond("adcli info --domain-controller=dc1.corp.example.com", 1, "");
        fake.respond("ldapsearch -LLL -o ldif-wrap=no -o nettimeout=20 -l 20 -Q -N -Y GSSAPI -H ldap://dc1.", 255, NO_SERVER);
        fake.respond(&computer.replace("ldap://dc1.", "ldap://dc9."), 0, &format!("dn: CN=LINUX01,{LINUX_OU}\n"));
        let shared = Mutex::new(Watched::default());
        let none = BTreeMap::new();
        let mut polled = Vec::new();
        let lines = logged(|| polled = (0..2).map(|_| poll_domain(&sys, &shared, &none).map(|p| p.machine.is_some())).collect());
        assert!(polled.iter().all(|p| matches!(p, Ok(true))), "{polled:?} {:?}", fake.commands());
        let infos: Vec<String> = fake.commands().into_iter().filter(|c| c.starts_with("adcli info")).collect();
        assert_eq!(infos, ["adcli info --domain-controller=dc1.corp.example.com -- corp.example.com", "adcli info -- corp.example.com"]);
        let reads: Vec<String> = fake.commands().into_iter().filter(|c| c.starts_with("ldapsearch")).collect();
        assert!(reads.iter().all(|c| c.contains("ldap://dc9.")), "{reads:?}");
        assert!(reads.iter().any(|c| c.contains("-b CN=HQ,CN=Sites,CN=Configuration")), "the refresh's site: {reads:?}");
        assert!(at(&lines, log::Level::Warn).is_empty(), "{lines:?}");
        let said: Vec<String> =
            at(&lines, log::Level::Debug).into_iter().filter(|w| w.contains("dc1.corp.example.com") && w.contains("reading from dc9")).collect();
        assert_eq!(said.len(), 1, "{lines:?}");

        // A new connection (an hour on): dc1 is not asked again, and nothing is
        // warned (until a refresh says it, the watch repeats it at debug).
        watched(&shared).connection = None;
        fake.log.lock().unwrap().clear();
        let lines = logged(|| assert!(poll_domain(&sys, &shared, &none).is_ok()));
        assert!(!fake.ran("adcli info --domain-controller"), "{:?}", fake.commands());
        assert!(at(&lines, log::Level::Warn).is_empty(), "{lines:?}");

        // The refresh that then runs warns, once.
        let refreshed = logged(|| {
            let _ = crate::update_machine(&sys, false);
            let _ = crate::update_machine(&sys, false);
        });
        let warned: Vec<String> = at(&refreshed, log::Level::Warn).into_iter().filter(|w| w.contains("dc1.corp.example.com")).collect();
        assert!(warned.len() == 1 && warned[0].contains("reading from dc9.corp.example.com"), "{refreshed:?}");
    }

    /// With the preferred domain controller failing, the watch's checks log
    /// no warning of it at each check (the
    /// network out: only the watch's own count of failed checks warns, once),
    /// and a ticket retry in one check does not ask it twice.
    #[test]
    fn a_failing_preferred_domain_controller_is_not_warned_of_at_each_check() {
        let (_d, sys, fake) = testing::sys();
        polled_domain(&sys, &fake, "domain_controller = \"dc1.corp.example.com\"\n");
        fake.respond("adcli info", 1, "");
        let shared = Mutex::new(Watched::default());
        let lines: Vec<_> = (0..5).flat_map(|_| domain_tick(&sys, &shared)).collect();
        let warned = at(&lines, log::Level::Warn);
        assert!(warned.len() == 1 && warned[0].contains("checks could not read the domain"), "{warned:?}");
        let asked = fake.commands().into_iter().filter(|c| c.starts_with("adcli info --domain-controller=dc1")).count();
        assert_eq!(asked, 1, "asked once, then recorded as failing: {:?}", fake.commands());

        let (_d, sys, fake) = testing::sys();
        let computer = polled_domain(&sys, &fake, "domain_controller = \"dc1.corp.example.com\"\n");
        sys.write_file(crate::state_paths::WATCH_CCACHE, b"stale", 0o600).unwrap();
        fake.respond("adcli info --domain-controller=dc1.corp.example.com", 1, "");
        let at9 = computer.replace("ldap://dc1.", "ldap://dc9.");
        fake.respond(&at9, 254, SKEW);
        let (f, s) = (fake.clone(), at9.clone());
        fake.on_run("kinit", move || f.respond(&s, 0, &format!("dn: CN=LINUX01,{LINUX_OU}\n")));
        let shared = Mutex::new(Watched::default());
        let lines = domain_tick(&sys, &shared);
        assert!(at(&lines, log::Level::Warn).is_empty(), "{lines:?}");
        let asked = fake.commands().into_iter().filter(|c| c.starts_with("adcli info --domain-controller")).count();
        assert_eq!(asked, 1, "{:?}", fake.commands());
    }

    /// #153: the preferred domain controller refuses the watch's reused ticket
    /// (the clock stepped). The ticket is what failed: the watch gets a new one
    /// and reads from that domain controller, records no failure of it, and the
    /// next refresh asks it and warns of nothing. Refusing a new ticket too, it
    /// fails, and is recorded.
    #[test]
    fn a_refused_reused_ticket_is_no_failure_of_the_preferred_domain_controller() {
        let dc1 = "ldapsearch -LLL -o ldif-wrap=no -o nettimeout=20 -l 20 -Q -N -Y GSSAPI -H ldap://dc1.corp.example.com -b";
        let root = "dn: \ndefaultNamingContext: DC=corp,DC=example,DC=com\nconfigurationNamingContext: CN=Configuration,DC=corp,DC=example,DC=com\n";
        for cured in [true, false] {
            let (_d, sys, fake) = testing::sys();
            let computer = polled_domain(&sys, &fake, "domain_controller = \"dc1.corp.example.com\"\n");
            fake.respond(
                "adcli info --domain-controller=dc1.corp.example.com",
                0,
                "domain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n",
            );
            sys.write_file(crate::state_paths::WATCH_CCACHE, b"stale", 0o600).unwrap();
            fake.respond(&computer.replace("ldap://dc1.", "ldap://dc9."), 0, &format!("dn: CN=LINUX01,{LINUX_OU}\n"));
            let rootdse = format!("{dc1}  -s base");
            fake.respond(&rootdse, 254, SKEW);
            if cured {
                let (f, r) = (fake.clone(), rootdse.clone());
                fake.on_run("kinit", move || f.respond(&r, 0, root));
            }
            let shared = Mutex::new(Watched::default());
            let lines = domain_tick(&sys, &shared);
            assert!(at(&lines, log::Level::Warn).is_empty(), "{lines:?}");
            let read_from = watched(&shared).connection.as_ref().map(|f| f.conn.dc.clone());
            let refreshed = logged(|| {
                let _ = crate::update_machine(&sys, false);
            });
            let warned = at(&refreshed, log::Level::Warn).into_iter().filter(|w| w.contains("preferred domain controller")).count();
            if cured {
                assert_eq!(read_from.as_deref(), Some("dc1.corp.example.com"), "{:?}", fake.commands());
                assert!(!sys.exists(crate::ad::preferred::RECORD), "a healthy domain controller recorded as failing");
                assert_eq!(warned, 0, "{refreshed:?}");
            } else {
                assert_eq!(read_from.as_deref(), Some("dc9.corp.example.com"), "{:?}", fake.commands());
                assert_eq!(warned, 1, "{refreshed:?}");
            }
        }
    }

    /// #156: the computer's result cannot be read (a newer lgp wrote it, or it is
    /// damaged). What it last said of refreshes still holds; a daemon that never
    /// read one uses the defaults, so that a refresh replaces the result, and
    /// says which once until the result reads again.
    #[test]
    fn an_unreadable_computer_result_keeps_the_last_settings_and_is_said_once() {
        let newer = format!(r#"{{"schema_version": {}, "a_newer_field": true}}"#, rsop::SCHEMA_VERSION + 1);
        for unreadable in ["{", newer.as_str()] {
            let (_d, sys, _fake) = testing::sys();
            let file = "/var/lib/lgp/rsop/machine.json";
            let mut settings = LastSettings::default();
            assert_eq!(settings.read(&sys), NativeSettings::default(), "no result: the defaults");
            refresh_machine_from(&sys, &Fixture::new(&sys, domain()));
            let mut r = rsop::load(&sys, "machine").unwrap().unwrap();
            r.native.background_refresh_disabled = true;
            r.native.refresh_minutes = Some(30);
            rsop::save(&sys, "machine", &r).unwrap();
            assert_eq!(settings.read(&sys), r.native);

            sys.write_file(file, unreadable.as_bytes(), 0o644).unwrap();
            let lines = logged(|| {
                for _ in 0..3 {
                    assert_eq!(settings.read(&sys), r.native, "background refresh is on again");
                }
            });
            let warned = at(&lines, log::Level::Warn);
            assert!(warned.len() == 1 && warned[0].contains(file) && warned[0].contains("`sudo lgp update`") && warned[0].contains("last read"), "{lines:?}");

            // A daemon started on it: the defaults, said.
            let mut started = LastSettings::default();
            let lines = logged(|| assert_eq!(started.read(&sys), NativeSettings::default()));
            assert!(at(&lines, log::Level::Warn).iter().any(|w| w.contains(file) && w.contains("defaults")), "{lines:?}");

            // Replaced, then damaged again: said again.
            rsop::save(&sys, "machine", &r).unwrap();
            assert_eq!(settings.read(&sys), r.native);
            sys.write_file(file, unreadable.as_bytes(), 0o644).unwrap();
            assert_eq!(at(&logged(|| drop(settings.read(&sys))), log::Level::Warn).len(), 1);
        }
    }

    /// #156: the watch keeps to the settings it last read (off stays off); one
    /// that read none checks, and refreshes the computer, which replaces the
    /// result; it does not poll the users, whose refreshes would stop on it.
    #[test]
    fn the_watch_on_an_unreadable_computer_result() {
        let (_d, sys, _fake) = testing::sys();
        let src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        refresh_user_from(&sys, &src, "jdoe", 1500);
        let shared = Mutex::new(Watched::default());
        watched(&shared).users.insert(1500, "jdoe".into());
        let mut off = rsop::load(&sys, "machine").unwrap().unwrap();
        off.native.background_refresh_disabled = true;
        rsop::save(&sys, "machine", &off).unwrap();
        assert!(tick(&sys, &shared, &src).is_empty());
        sys.write_file("/var/lib/lgp/rsop/machine.json", b"{", 0o644).unwrap();
        assert!(tick(&sys, &shared, &src).is_empty(), "off by policy, and on again once the result was damaged");

        let shared = Mutex::new(Watched::default());
        watched(&shared).users.insert(1500, "jdoe".into());
        assert!(poll(&sys, &src, &watched(&shared).users.clone()).unwrap().users.is_empty());
        assert!(waited_then_refreshed(&tick_with(&sys, &shared, &src, &|| refresh_machine_from(&sys, &src))));
        assert!(watched(&shared).due.is_empty());
        assert!(rsop::load(&sys, "machine").unwrap().is_some(), "replaced");
        assert!(tick(&sys, &shared, &src).is_empty() && watched(&shared).due.is_empty(), "quiet again");
    }

    /// #156: while the computer's result cannot be read, a user refresh would
    /// stop on it: a user who is due waits, and is refreshed once it is replaced;
    /// nobody is scheduled by default settings the policy may have turned off.
    #[test]
    fn users_wait_for_a_readable_computer_result() {
        let (_d, sys, fake) = testing::sys();
        domain_users(&fake, &[(1500, "jdoe"), (1600, "asmith")]);
        logind(&sys, "2", 1500, "user", "active");
        let (mut s, mut users) = (UserSchedule::default(), BTreeMap::new());
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        s.due.values_mut().for_each(|t| *t = Instant::now() - Duration::from_secs(1));
        logind(&sys, "3", 1600, "user", "active");
        let mut refreshed = Vec::new();
        sys.write_file("/var/lib/lgp/rsop/machine.json", b"{", 0o644).unwrap();
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            Ok(())
        });
        assert!(refreshed.is_empty() && s.next(1600).is_none(), "{refreshed:?}");
        refresh_machine_from(&sys, &Fixture::new(&sys, domain()));
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            Ok(())
        });
        assert_eq!(refreshed, ["jdoe"]);
        assert!(s.next(1600).is_some());
    }

    /// The poll takes no refresh lock: a logon (or any refresh) can take it at
    /// any moment of a poll, also one that fails; and the poll stops before
    /// its next read when a logon waits.
    #[test]
    fn a_poll_never_keeps_a_logon_waiting() {
        let (d, sys, fake) = testing::sys();
        let computer = polled_domain(&sys, &fake, "");
        let shared = Mutex::new(Watched::default());
        let users = BTreeMap::from([(1500, "jdoe".to_owned())]);
        // Each command of the poll: can a logon take the lock now?
        let root = d.path().to_path_buf();
        let took = std::sync::Arc::new(Mutex::new(Vec::new()));
        let t = took.clone();
        fake.on_run("", move || {
            let logon = Sys::new(root.clone(), false, Box::new(crate::sys::testing::FakeRunner::default()));
            // Up to 1 s, not 0: a process another test starts meanwhile inherits
            // a probe's flock fd until its exec (BUG-6); a poll holding the lock
            // would still fail every probe.
            t.lock().unwrap().push(crate::engine::lock_within(&logon, Some(Duration::from_secs(1))).is_ok());
        });
        assert!(poll_domain(&sys, &shared, &users).is_ok());
        fake.respond(&computer, 1, "");
        assert!(poll_domain(&sys, &shared, &users).is_err());
        let took = took.lock().unwrap().clone();
        assert!(took.len() > 5 && took.iter().all(|t| *t), "{took:?}");

        // A logon waits: nothing is read.
        let pending = sys.path("/run/lgp/logon-pending/4242");
        std::fs::create_dir_all(pending.parent().unwrap()).unwrap();
        std::fs::write(&pending, b"").unwrap();
        fake.log.lock().unwrap().clear();
        assert_eq!(poll_domain(&sys, &shared, &users).unwrap(), Polled::default());
        assert!(fake.commands().is_empty(), "{:?}", fake.commands());
        std::fs::remove_file(&pending).unwrap();
        // A logon starts waiting during the computer's read: no user is read.
        fake.respond(&computer, 0, &format!("dn: CN=LINUX01,{LINUX_OU}\n"));
        let mark = pending.clone();
        fake.on_run(&computer, move || std::fs::write(&mark, b"").unwrap());
        let polled = poll_domain(&sys, &shared, &users).unwrap();
        assert!(polled.users.is_empty());
        assert!(!fake.commands().iter().any(|c| c.contains("sAMAccountName=jdoe")), "{:?}", fake.commands());
    }

    /// The same, held the other way: while a refresh (or a logon) holds the
    /// lock, a poll runs to its end, computer and user, without waiting for it.
    #[test]
    fn a_poll_runs_while_a_refresh_holds_the_lock() {
        let (dir, sys, fake) = testing::sys();
        polled_domain(&sys, &fake, "");
        let _held = crate::engine::lock(&sys).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        // The thread owns the temporary root: if it is left behind (the poll
        // waits), the root goes only when the poll ends.
        let poll = std::thread::spawn(move || {
            let _dir = dir;
            let shared = Mutex::new(Watched::default());
            let users = BTreeMap::from([(1500, "jdoe".to_owned())]);
            let _ = tx.send(poll_domain(&sys, &shared, &users).map(|p| p.machine.is_some()).map_err(|e| format!("{e:#}")));
        });
        let polled = match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(polled) => polled,
            // The poll panicked: fail with its message.
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => match poll.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(()) => panic!("the poll ended without a result"),
            },
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("the poll waited for the lock"),
        };
        assert_eq!(polled, Ok(true));
        assert!(fake.commands().iter().any(|c| c.contains("sAMAccountName=jdoe")), "the user read too: {:?}", fake.commands());
    }

    /// What the watch remembers of a user goes when the user logs off: a
    /// refresh started for one directory (B) that did not finish, a logoff,
    /// a logon back at A, then B again is a change again.
    #[test]
    fn a_user_who_logs_off_starts_afresh() {
        let (_d, sys, _fake) = testing::sys();
        let shared = Mutex::new(Watched::default());
        watched(&shared).users.insert(1500, "jdoe".into());
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        refresh_user_from(&sys, &src, "jdoe", 1500);
        // B: jdoe is due; the refresh does not happen (jdoe logs off first).
        src.snap.gpos.get_mut("{B}").unwrap().version = 2;
        refresh_machine_from(&sys, &src);
        tick(&sys, &shared, &src);
        assert_eq!(watched(&shared).due.keys().copied().collect::<Vec<_>>(), vec![1500]);
        assert!(watched(&shared).triggered.contains_key("user-jdoe"));
        // Logoff.
        {
            let mut w = watched(&shared);
            w.users.clear();
            w.due.clear();
        }
        tick(&sys, &shared, &src);
        assert!(!watched(&shared).triggered.contains_key("user-jdoe") && watched(&shared).baselines.is_empty(), "forgotten");
        // Back to A; jdoe logs on (the user's own ticket).
        src.snap.gpos.get_mut("{B}").unwrap().version = 1;
        refresh_machine_from(&sys, &src);
        let logon = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let principal = Principal::User { name: "jdoe".into(), ccache: Some("FILE:/tmp/krb5cc_1500".into()) };
        Engine::new(&sys, None).refresh(Some(&src), &principal, Some(&logon), vec![]).unwrap();
        watched(&shared).users.insert(1500, "jdoe".into());
        tick(&sys, &shared, &src);
        assert!(watched(&shared).due.is_empty(), "the logon's baseline");
        // B again: a change.
        src.snap.gpos.get_mut("{B}").unwrap().version = 2;
        refresh_machine_from(&sys, &src);
        tick(&sys, &shared, &src);
        assert_eq!(watched(&shared).due.keys().copied().collect::<Vec<_>>(), vec![1500], "B is a change again, not a refresh already started");
    }

    /// A [`Fixture`] whose users' GPOs cannot be read; the computer's can.
    struct UsersUnreadable<'a>(&'a Fixture<'a>);

    impl PolicySource for UsersUnreadable<'_> {
        fn snapshot(&self, p: &Principal) -> Result<Snapshot> {
            match p {
                Principal::User { .. } => anyhow::bail!("the domain controller refused the user's read"),
                Principal::Machine => self.0.snapshot(p),
            }
        }
        fn wmi_filter(&self, reference: &str) -> Result<Option<(String, String)>> {
            self.0.wmi_filter(reference)
        }
        fn fetch_gpo(&self, gpo: &Gpo) -> Result<std::path::PathBuf> {
            self.0.fetch_gpo(gpo)
        }
        fn directory(&self) -> Option<&dyn crate::source::Directory> {
            None
        }
    }

    /// LAB row 99 waits for this line before editing: the watch says at info
    /// when it takes a logged-on user's baseline, once (not at every check),
    /// and again after a logoff and a logon; not while it cannot read the
    /// user's GPOs (no baseline is taken then).
    #[test]
    fn the_watch_says_once_when_it_takes_a_logons_baseline() {
        let (_d, sys, _fake) = testing::sys();
        let shared = Mutex::new(Watched::default());
        let src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        let log_on = || {
            let user = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
            let principal = Principal::User { name: "jdoe".into(), ccache: Some("FILE:/tmp/krb5cc_1500".into()) };
            assert!(Engine::new(&sys, None).refresh(Some(&src), &principal, Some(&user), vec![]).unwrap().watch_user_ticket);
            watched(&shared).users.insert(1500, "jdoe".into());
        };
        let said = |f: &dyn Fn()| {
            let lines = logged(f);
            lines.into_iter().filter(|(_, m)| m.contains("watching jdoe's")).collect::<Vec<_>>()
        };
        let line = vec![(log::Level::Info, "change watch: watching jdoe's Group Policy from now on".to_owned())];
        let nothing: Vec<(log::Level, String)> = Vec::new();
        log_on();

        // jdoe's GPOs cannot be read: no baseline, nothing said.
        assert_eq!(said(&|| assert!(tick(&sys, &shared, &UsersUnreadable(&src)).is_empty())), nothing);
        assert!(watched(&shared).baselines.is_empty());
        // The first check that reads them takes it and says so.
        assert_eq!(said(&|| assert!(tick(&sys, &shared, &src).is_empty())), line);
        assert!(watched(&shared).baselines.contains_key("user-jdoe"));
        // Not at the next checks, a failed read among them.
        assert_eq!(said(&|| assert!(tick(&sys, &shared, &src).is_empty())), nothing);
        assert_eq!(said(&|| assert!(tick(&sys, &shared, &UsersUnreadable(&src)).is_empty())), nothing);
        assert_eq!(said(&|| assert!(tick(&sys, &shared, &src).is_empty())), nothing);

        // Logoff, then a logon: a new baseline, said again, once.
        watched(&shared).users.clear();
        assert_eq!(said(&|| assert!(tick(&sys, &shared, &src).is_empty())), nothing);
        assert!(watched(&shared).baselines.is_empty(), "forgotten");
        log_on();
        assert_eq!(said(&|| assert!(tick(&sys, &shared, &src).is_empty())), line);
        assert_eq!(said(&|| assert!(tick(&sys, &shared, &src).is_empty())), nothing);
        assert!(watched(&shared).due.is_empty(), "the baselines are no change");
    }

    /// AC4: off by policy, the watch reads nothing (no kinit, no LDAP); on, it
    /// goes to the domain.
    #[test]
    fn a_watch_that_is_off_reads_nothing() {
        let (_d, sys, fake) = testing::sys();
        sys.write_file(
            crate::config::CONFIG_PATH,
            b"domain = \"corp.example.com\"\nrealm = \"CORP.EXAMPLE.COM\"\ncomputer_account = \"LINUX01$\"\nkeytab = \"/etc/krb5.keytab\"\n",
            0o644,
        )
        .unwrap();
        crate::config::Config::require(&sys).unwrap();
        let shared = Mutex::new(Watched::default());
        let mut ran = false;
        let mut check = |native: NativeSettings| {
            let mut r = rsop::load(&sys, "machine").unwrap().unwrap_or_else(|| {
                refresh_machine_from(&sys, &Fixture::new(&sys, domain()));
                rsop::load(&sys, "machine").unwrap().unwrap()
            });
            r.native = native;
            rsop::save(&sys, "machine", &r).unwrap();
            fake.log.lock().unwrap().clear();
            watch_tick(&sys, &shared, &mut |users| poll_domain(&sys, &shared, users), &mut |_| {}, &mut || ran = true);
            fake.commands()
        };
        assert_eq!(check(NativeSettings { change_watch_disabled: true, ..Default::default() }), Vec::<String>::new());
        assert_eq!(check(NativeSettings { background_refresh_disabled: true, ..Default::default() }), Vec::<String>::new());
        let on = check(NativeSettings::default());
        assert!(on.iter().any(|c| c.starts_with("kinit")), "{on:?}");
        assert!(!ran, "the fake domain answered nothing useful: no refresh");
    }

    /// AC5: a poll that fails (no domain controller, kinit failing) triggers
    /// nothing, for the computer or for users.
    #[test]
    fn a_failed_poll_triggers_nothing() {
        let (_d, sys, _fake) = testing::sys();
        let shared = Mutex::new(Watched::default());
        watched(&shared).users.insert(1500, "jdoe".into());
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        src.snap.gpos.get_mut("{B}").unwrap().version = 2;
        // Connecting fails.
        let (mut waited, mut refreshed) = (false, false);
        watch_tick(&sys, &shared, &mut |_| anyhow::bail!("cannot authenticate as LINUX01$"), &mut |_| waited = true, &mut || refreshed = true);
        assert!(!waited && !refreshed);
        // Connected, but every read fails.
        src.fail = true;
        assert!(tick(&sys, &shared, &src).is_empty());
        assert!(watched(&shared).due.is_empty());
        // Back: the change is seen.
        src.fail = false;
        assert!(waited_then_refreshed(&tick(&sys, &shared, &src)));
    }

    /// jdoe logged on (read with jdoe's own ticket) and the watch took its
    /// baseline; then the domain went away and `offline` refreshes jdoe's
    /// policy with `ccache` (a second logon, or the background refresh with
    /// `None`), after `edit` changed the directory. Returns the users due
    /// after the watch's check with the domain back.
    fn due_after_an_offline_refresh(ccache: Option<&str>, edit: impl Fn(&mut Fixture)) -> Vec<u32> {
        let (_d, sys, _fake) = testing::sys();
        let mut src = Fixture::new(&sys, domain());
        src.users.insert("jdoe".into(), Snapshot { principal_dn: format!("CN=jdoe,OU=Staff,{DOMAIN}"), ..domain() });
        refresh_machine_from(&sys, &src);
        let jdoe = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let logon = Principal::User { name: "jdoe".into(), ccache: Some("FILE:/tmp/krb5cc_1500".into()) };
        let online = Engine::new(&sys, None).refresh(Some(&src), &logon, Some(&jdoe), vec![]).unwrap();
        let shared = Mutex::new(Watched::default());
        watched(&shared).users.insert(1500, "jdoe".into());
        assert!(tick(&sys, &shared, &src).is_empty() && watched(&shared).due.is_empty(), "the logon's baseline");

        edit(&mut src);
        // A later second: the offline RSOP has a time of its own.
        std::thread::sleep(Duration::from_millis(1100));
        let away = Fixture { fail: true, ..Fixture::new(&sys, src.snap.clone()) };
        let principal = Principal::User { name: "jdoe".into(), ccache: ccache.map(str::to_owned) };
        let offline = Engine::new(&sys, None).refresh(Some(&away), &principal, Some(&jdoe), vec![]).unwrap();
        assert!(!offline.online && offline.watch_user_ticket && offline.time != online.time, "{offline:?}");
        assert_eq!((&offline.watch_fingerprint, offline.watch_read()), (&online.watch_fingerprint, online.time.as_str()), "the online read kept");

        tick(&sys, &shared, &src);
        let due = watched(&shared).due.keys().copied().collect();
        watched(&shared).due.clear();
        tick(&sys, &shared, &src);
        assert!(watched(&shared).due.is_empty(), "triggered twice for one edit");
        due
    }

    /// REV-remote-refresh-1: an offline refresh is not a new logon baseline.
    #[test]
    fn an_edit_made_while_the_domain_was_away_is_seen_after_an_offline_refresh() {
        let edit = |src: &mut Fixture| src.users.get_mut("jdoe").unwrap().gpos.get_mut("{B}").unwrap().version = 2;
        assert_eq!(due_after_an_offline_refresh(Some("FILE:/tmp/krb5cc_1500"), edit), [1500], "an offline logon");
        assert_eq!(due_after_an_offline_refresh(None, edit), [1500], "an offline background refresh");
    }

    /// REV-remote-refresh-1: the baseline kept is not a change either.
    #[test]
    fn an_offline_refresh_alone_makes_nobody_due() {
        assert!(due_after_an_offline_refresh(Some("FILE:/tmp/krb5cc_1500"), |_| {}).is_empty());
        assert!(due_after_an_offline_refresh(None, |_| {}).is_empty());
    }

    /// The computer's offline refresh keeps the last online fingerprint too.
    #[test]
    fn the_computer_sees_an_edit_made_while_the_domain_was_away() {
        let (_d, sys, _fake) = testing::sys();
        let shared = Mutex::new(Watched::default());
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        assert!(tick(&sys, &shared, &src).is_empty());
        src.snap.gpos.get_mut("{B}").unwrap().version = 2;
        refresh_machine_from(&sys, &Fixture { fail: true, ..Fixture::new(&sys, src.snap.clone()) });
        assert!(!rsop::load(&sys, "machine").unwrap().unwrap().online);
        assert!(waited_then_refreshed(&tick(&sys, &shared, &src)));
    }

    /// What the log said on this thread while `f` ran: (level, message); the
    /// tests of other modules use it too (one logger for all the tests).
    pub(crate) fn logged(f: impl FnOnce()) -> Vec<(log::Level, String)> {
        thread_local! {
            static LINES: std::cell::RefCell<Option<Vec<(log::Level, String)>>> = const { std::cell::RefCell::new(None) };
        }
        struct Capture;
        impl log::Log for Capture {
            fn enabled(&self, _: &log::Metadata) -> bool {
                true
            }
            fn log(&self, r: &log::Record) {
                LINES.with(|l| {
                    if let Some(lines) = l.borrow_mut().as_mut() {
                        lines.push((r.level(), r.args().to_string()));
                    }
                });
            }
            fn flush(&self) {}
        }
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            log::set_logger(&Capture).expect("no other logger in the tests");
            log::set_max_level(log::LevelFilter::Debug);
        });
        LINES.with(|l| *l.borrow_mut() = Some(Vec::new()));
        f();
        LINES.with(|l| l.borrow_mut().take().unwrap_or_default())
    }

    fn at(lines: &[(log::Level, String)], level: log::Level) -> Vec<String> {
        lines.iter().filter(|(l, _)| *l == level).map(|(_, m)| m.clone()).collect()
    }

    /// iface-state-version: at start on a state a newer lgp wrote, or on join's own
    /// record that does not read, the daemon says to install that lgp, not to leave
    /// and join (both refuse that state), and leaves the file as it is; any other
    /// failure keeps the leave-and-join hint.
    #[test]
    fn state_version_a_newer_state_at_start_names_the_lgp_to_install() {
        let (_d, sys, _fake) = testing::sys();
        sys.write_file(
            crate::config::CONFIG_PATH,
            b"domain = \"corp.example.com\"\nrealm = \"CORP.EXAMPLE.COM\"\ncomputer_account = \"LINUX01$\"\nkeytab = \"/etc/krb5.keytab\"\n",
            0o644,
        )
        .unwrap();
        let newer = br#"{"format": 2, "files": {}, "cse": {}}"#;
        sys.write_file(crate::state_paths::STATE_FILE, newer, 0o600).unwrap();
        let lines = logged(|| upgrade_join_setup(&sys));
        let errors = at(&lines, log::Level::Error);
        assert_eq!(errors.len(), 1, "{lines:?}");
        assert!(
            errors[0].contains("written by a newer lgp (format 2; this lgp reads up to 1)") && errors[0].contains("install that lgp version or a newer one"),
            "{}",
            errors[0]
        );
        assert!(lines.iter().all(|(_, m)| !m.contains("lgp leave")), "{lines:?}");
        assert_eq!(sys.read_opt(crate::state_paths::STATE_FILE).unwrap().unwrap(), newer);

        // Join's own record does not read: leave and join stop on it too.
        let unreadable = br#"{"format": 1, "files": {}, "cse": {"join": {"pam": ["a", "newer", "shape"]}}}"#;
        sys.write_file(crate::state_paths::STATE_FILE, unreadable, 0o600).unwrap();
        let lines = logged(|| upgrade_join_setup(&sys));
        let errors = at(&lines, log::Level::Error);
        assert_eq!(errors.len(), 1, "{lines:?}");
        assert!(errors[0].contains("cannot read the record \"join\"") && errors[0].contains("install the lgp version that wrote it"), "{}", errors[0]);
        assert!(!errors[0].contains("run `lgp leave`"), "{}", errors[0]);
        assert_eq!(sys.read_opt(crate::state_paths::STATE_FILE).unwrap().unwrap(), unreadable);

        sys.write_file(crate::state_paths::STATE_FILE, b"{", 0o600).unwrap();
        let lines = logged(|| upgrade_join_setup(&sys));
        let warnings = at(&lines, log::Level::Warn);
        assert!(warnings.len() == 1 && warnings[0].contains("run `lgp leave` and `lgp join`") && warnings[0].contains("corrupt"), "{lines:?}");
    }

    /// What ldapsearch printed in the lab after the client's clock stepped an
    /// hour (BUG-13).
    const SKEW: &str = "ldap_sasl_interactive_bind: Local error (-2)\n\tadditional info: SASL(-1): generic failure: GSSAPI Error: \
                        Unspecified GSS failure.  Minor code may provide more information (Clock skew too great)";
    const NO_SERVER: &str = "ldap_sasl_interactive_bind: Can't contact LDAP server (-1)";
    /// What kinit prints when the clock is off by more than the KDC allows.
    const KINIT_SKEW: &str = "kinit: Clock skew too great while getting initial credentials";

    /// BUG-13: the one reading of a failed check's error text: Kerberos errors
    /// a new ticket can cure, and nothing else (the hint lgp adds to a failed
    /// kinit, "the clock differs ... by more than 5 minutes", is not one). kinit's
    /// own clock error matches too, so the text alone cannot tell a failed
    /// kinit from a refused ticket: whether a check retries depends on where it
    /// failed ([`kinit_failing_is_not_retried`]), and so does the warning's
    /// wording ([`a_watch_whose_kinit_keeps_failing_says_no_ticket_was_got`]).
    #[test]
    fn a_new_ticket_cures_only_kerberos_ticket_errors() {
        let cause = kerberos_retry_cause;
        assert!(cause(SKEW).is_some_and(|c| c.contains("clock")), "{:?}", cause(SKEW));
        assert!(cause(KINIT_SKEW).is_some_and(|c| c.contains("clock")), "kinit's own clock error matches");
        for e in [
            "GSSAPI Error: Unspecified GSS failure.  Minor code may provide more information (Ticket not yet valid)",
            "GSSAPI Error: ... (Ticket expired)",
            "GSSAPI Error: ... (No Kerberos credentials available (default cache: FILE:/var/lib/lgp/watch.ccache))",
            "GSSAPI Error: ... (Matching credential not found)",
            "GSSAPI Error: ... (Credentials cache file '/var/lib/lgp/watch.ccache' not found)",
        ] {
            assert!(cause(e).is_some(), "{e}");
        }
        for e in [
            NO_SERVER,
            "LDAP search of  on dc1 failed: exit code 255",
            "cannot authenticate as LINUX01$ with /etc/krb5.keytab: kinit: Cannot contact any KDC for realm 'CORP.EXAMPLE.COM'\n\
             Common causes: the domain controller is unreachable (network down or blocked), the clock differs from the domain \
             controller by more than 5 minutes, the computer account was deleted or reset in AD, or DNS cannot find the KDC.",
            "ldap_search_ext: Insufficient access (50)",
        ] {
            assert_eq!(cause(e), None, "{e}");
        }
    }

    /// BUG-13: after a clock step the domain refuses the reused ticket; the
    /// check removes watch.ccache, gets a new ticket and reads again in the
    /// same tick, which then counts as a check that worked.
    #[test]
    fn a_refused_ticket_is_replaced_and_the_check_retried_at_once() {
        let (_d, sys, fake) = testing::sys();
        let computer = polled_domain(&sys, &fake, "");
        let ccache = sys.path(crate::state_paths::WATCH_CCACHE);
        sys.write_file(crate::state_paths::WATCH_CCACHE, b"stale ticket", 0o600).unwrap();
        fake.respond(&computer, 254, SKEW);
        let gone_at_kinit = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (seen, f, path, search) = (gone_at_kinit.clone(), fake.clone(), ccache.clone(), computer.clone());
        fake.on_run("kinit", move || {
            seen.lock().unwrap().push(!path.exists());
            f.respond(&search, 0, &format!("dn: CN=LINUX01,{LINUX_OU}\n"));
        });
        let shared = Mutex::new(Watched::default());
        let lines = logged(|| watch_tick(&sys, &shared, &mut |users| poll_domain(&sys, &shared, users), &mut |_| {}, &mut || {}));
        let ran = |p: &str| fake.commands().iter().filter(|c| c.starts_with(p)).count();
        assert_eq!((ran("kinit"), ran(&computer)), (1, 2), "{:?}", fake.commands());
        assert_eq!(*gone_at_kinit.lock().unwrap(), [true], "watch.ccache removed before the new ticket");
        assert!(watched(&shared).connection.is_some(), "the retry worked");
        assert_eq!(watched(&shared).failed_checks, 0);
        assert!(at(&lines, log::Level::Warn).is_empty(), "{lines:?}");
        assert!(at(&lines, log::Level::Debug).iter().any(|l| l.contains("clock differs") && l.contains("getting a new ticket")), "{lines:?}");
    }

    /// REV-watch-fixes-2: with no ticket to reuse, a retry only repeats the
    /// kinit the check just ran. kinit failing on the clock is one kinit per
    /// check, no LDAP read and a failed check; a ticket kinit just got that the
    /// domain refuses is not replaced either.
    #[test]
    fn kinit_failing_is_not_retried() {
        let (_d, sys, fake) = testing::sys();
        let computer = polled_domain(&sys, &fake, "");
        fake.respond("klist -s", 1, "");
        fake.respond("kinit", 1, KINIT_SKEW);
        let shared = Mutex::new(Watched::default());
        let tick = || logged(|| watch_tick(&sys, &shared, &mut |users| poll_domain(&sys, &shared, users), &mut |_| {}, &mut || {}));
        let ran = |p: &str| fake.commands().iter().filter(|c| c.starts_with(p)).count();
        let lines = tick();
        assert_eq!((ran("kinit"), ran("ldapsearch"), ran("adcli")), (1, 0, 0), "{:?}", fake.commands());
        assert_eq!(watched(&shared).failed_checks, 1);
        assert!(!at(&lines, log::Level::Debug).iter().any(|l| l.contains("getting a new ticket")), "{lines:?}");

        fake.respond("kinit", 0, "");
        fake.respond(&computer, 254, SKEW);
        fake.log.lock().unwrap().clear();
        tick();
        assert_eq!((ran("kinit"), ran(&computer)), (1, 1), "{:?}", fake.commands());
        assert_eq!(watched(&shared).failed_checks, 2);
    }

    /// The warning's wording for each kind of failed check: one that got no
    /// ticket says so, with the clock when kinit names it, never a refused
    /// ticket; one whose ticket the domain refused says that.
    #[test]
    fn the_warning_tells_a_failed_kinit_from_a_refused_ticket() {
        let kinit = |text: &str| anyhow::Error::new(NoTicket(anyhow::anyhow!("cannot authenticate as LINUX01$ with /etc/krb5.keytab: {text}")));
        let no_ticket_clock = "the watch could not get a ticket: the clock differs from the domain controller's";
        assert_eq!(failure_cause(&kinit(KINIT_SKEW)).as_deref(), Some(no_ticket_clock));
        assert_eq!(failure_cause(&kinit("kinit: Cannot contact any KDC for realm 'CORP.EXAMPLE.COM'")).as_deref(), Some("the watch could not get a ticket"));
        assert_eq!(failure_cause(&anyhow::anyhow!("LDAP search of  on dc1 failed: {SKEW}")).as_deref(), kerberos_retry_cause(SKEW));
        assert!(kerberos_retry_cause(SKEW).is_some_and(|c| c.starts_with("the domain controller refused the watch's ticket")));
        assert_eq!(failure_cause(&anyhow::anyhow!("{NO_SERVER}")), None);
        // Shown as the error it holds, so the log reads as before.
        assert_eq!(format!("{:#}", kinit(KINIT_SKEW)), format!("cannot authenticate as LINUX01$ with /etc/krb5.keytab: {KINIT_SKEW}"));
    }

    /// One tick of the change watch on the domain ([`poll_domain`]), logged.
    fn domain_tick(sys: &Sys, shared: &Mutex<Watched>) -> Vec<(log::Level, String)> {
        logged(|| watch_tick(sys, shared, &mut |users| poll_domain(sys, shared, users), &mut |_| {}, &mut || {}))
    }

    /// REV-watch-followups-1: kinit failing on the clock at every check (no
    /// ticket to reuse): the warning says no ticket was got and why, and does
    /// not blame the domain controller for refusing one.
    #[test]
    fn a_watch_whose_kinit_keeps_failing_says_no_ticket_was_got() {
        let (_d, sys, fake) = testing::sys();
        polled_domain(&sys, &fake, "");
        fake.respond("klist -s", 1, "");
        fake.respond("kinit", 1, KINIT_SKEW);
        let shared = Mutex::new(Watched::default());
        let lines: Vec<_> = (0..3).flat_map(|_| domain_tick(&sys, &shared)).collect();
        let warned = at(&lines, log::Level::Warn);
        assert_eq!(warned.len(), 1, "{lines:?}");
        assert!(
            warned[0].contains("(the watch could not get a ticket: the clock differs from the domain controller's; cannot authenticate")
                && warned[0].contains(KINIT_SKEW)
                && !warned[0].contains("refused"),
            "{warned:?}"
        );
    }

    /// REV-watch-followups-1, with failover: dc1 (the refresh's) does not
    /// answer and dc9, which a discovery finds, refuses the ticket. The warning
    /// names the cause of the last failed check, whatever the earlier ones were:
    /// kinit failing, then a ticket refused at dc9; or a reused ticket refused
    /// at dc9, then (the same check's new ticket, or a later check's) kinit failing.
    #[test]
    fn the_warning_names_the_last_checks_cause_across_domain_controllers() {
        let (_d, sys, fake) = testing::sys();
        let computer = polled_domain(&sys, &fake, "");
        let at_dc9 = computer.replace("ldap://dc1.", "ldap://dc9.");
        fake.respond(&computer, 255, NO_SERVER);
        fake.respond(&at_dc9, 254, SKEW);
        let ran = |p: &str| fake.commands().iter().filter(|c| c.starts_with(p)).count();
        let refused = "(the domain controller refused the watch's ticket: the clock differs from the domain controller's; ";
        let no_ticket = "(the watch could not get a ticket: the clock differs from the domain controller's; cannot authenticate";

        // kinit fails twice, then gets a ticket that dc9 refuses (a new one: not retried).
        let shared = Mutex::new(Watched::default());
        fake.respond("klist -s", 1, "");
        fake.respond("kinit", 1, KINIT_SKEW);
        for _ in 0..2 {
            assert!(at(&domain_tick(&sys, &shared), log::Level::Warn).is_empty());
        }
        fake.respond("kinit", 0, "");
        fake.log.lock().unwrap().clear();
        let lines = domain_tick(&sys, &shared);
        assert_eq!((ran("kinit"), ran(&computer), ran(&at_dc9)), (1, 1, 1), "failed over to dc9: {:?}", fake.commands());
        let warned = at(&lines, log::Level::Warn);
        assert!(warned.len() == 1 && warned[0].contains(refused) && warned[0].contains("LDAP search"), "{lines:?}");

        // A reused ticket refused at dc9 twice (each check's new ticket too),
        // then a check whose reused ticket dc9 refuses and whose kinit fails.
        let shared = Mutex::new(Watched::default());
        fake.respond("klist -s", 0, "");
        for _ in 0..2 {
            assert!(at(&domain_tick(&sys, &shared), log::Level::Warn).is_empty());
        }
        fake.respond("kinit", 1, KINIT_SKEW);
        fake.log.lock().unwrap().clear();
        let lines = domain_tick(&sys, &shared);
        assert_eq!((ran("kinit"), ran(&at_dc9)), (1, 1), "reused, refused at dc9, then kinit: {:?}", fake.commands());
        let warned = at(&lines, log::Level::Warn);
        assert!(warned.len() == 1 && warned[0].contains(no_ticket) && !warned[0].contains("refused"), "{lines:?}");
    }

    /// BUG-13: an error a new ticket cannot cure (the network) keeps the
    /// ticket and is not retried; a retry that fails too fails the check.
    #[test]
    fn other_errors_keep_the_ticket_and_a_retry_is_made_once() {
        let (_d, sys, fake) = testing::sys();
        let computer = polled_domain(&sys, &fake, "");
        let ccache = sys.path(crate::state_paths::WATCH_CCACHE);
        sys.write_file(crate::state_paths::WATCH_CCACHE, b"ticket", 0o600).unwrap();
        let shared = Mutex::new(Watched::default());
        let none = BTreeMap::new();
        fake.respond(&computer, 255, NO_SERVER);
        assert!(poll_domain(&sys, &shared, &none).is_err());
        let ran = |p: &str| fake.commands().iter().filter(|c| c.starts_with(p)).count();
        assert_eq!((ran("kinit"), ran(&computer)), (0, 1), "{:?}", fake.commands());
        assert!(ccache.exists(), "the ticket kept");
        // The clock is wrong for good: one new ticket, one more read, then the check fails.
        fake.respond(&computer, 254, SKEW);
        fake.log.lock().unwrap().clear();
        assert!(poll_domain(&sys, &shared, &none).is_err());
        assert_eq!((ran("kinit"), ran(&computer)), (1, 2), "{:?}", fake.commands());
        assert!(watched(&shared).connection.is_none());
    }

    /// BUG-13: checks that keep failing are said once, at warn, when they span
    /// max(3 intervals, 15 minutes), with the cause; the first check that
    /// works again is said once, at info. No line per failed check above debug.
    #[test]
    fn a_watch_that_keeps_failing_says_so_once() {
        assert_eq!([1, 4, 5, 15, 1440].map(failed_checks_to_warn), [15, 4, 3, 3, 3]);
        let (_d, sys, _fake) = testing::sys();
        let src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        assert_eq!(rsop::load(&sys, "machine").unwrap().unwrap().native.change_watch(), Some(5), "every 5 minutes: 3 failed checks");
        let shared = Mutex::new(Watched::default());
        let failing = |n: usize| {
            logged(|| {
                for _ in 0..n {
                    watch_tick(&sys, &shared, &mut |_| Err(anyhow::anyhow!("LDAP search of  on dc1 failed: {SKEW}")), &mut |_| {}, &mut || {});
                }
            })
        };
        let working = || logged(|| assert!(tick(&sys, &shared, &src).is_empty()));
        let loud = |lines: &[(log::Level, String)]| lines.iter().filter(|(l, _)| *l <= log::Level::Info).cloned().collect::<Vec<_>>();

        let lines = failing(2);
        assert!(loud(&lines).is_empty(), "below the threshold: {lines:?}");
        let lines = failing(5);
        let warned = at(&lines, log::Level::Warn);
        assert_eq!(warned.len(), 1, "{lines:?}");
        assert!(warned[0].contains("last 3 checks") && warned[0].contains("clock differs") && warned[0].contains("Clock skew too great"), "{warned:?}");
        assert_eq!(loud(&lines).len(), 1, "{lines:?}");
        // A check skipped for a logon neither fails nor works.
        let lines = logged(|| watch_tick(&sys, &shared, &mut |_| Ok(Polled::default()), &mut |_| {}, &mut || {}));
        assert!(loud(&lines).is_empty() && watched(&shared).said_failing, "{lines:?}");
        let lines = working();
        assert_eq!(loud(&lines), [(log::Level::Info, "change watch: reading the domain again after 7 failed checks".to_owned())]);
        assert!(loud(&working()).is_empty(), "said once");
        // A short outage, never said; the count starts again.
        assert!(loud(&failing(2)).is_empty());
        assert!(loud(&working()).is_empty());
        assert_eq!(watched(&shared).failed_checks, 0);
        // A failure that is not Kerberos: said with its own error.
        let lines = logged(|| {
            for _ in 0..3 {
                watch_tick(&sys, &shared, &mut |_| Err(anyhow::anyhow!("{NO_SERVER}")), &mut |_| {}, &mut || {});
            }
        });
        assert_eq!(at(&lines, log::Level::Warn).len(), 1, "{lines:?}");
        assert!(at(&lines, log::Level::Warn)[0].ends_with(&format!("refresh ({NO_SERVER})")), "{lines:?}");
    }
}
