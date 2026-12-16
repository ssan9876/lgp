//! Desktop (GNOME) policies -> dconf databases with locks.
//!
//! **Computer Configuration** writes the `local` system database
//! (`/etc/dconf/db/local.d/90-lgp`), which the default profile
//! (`/etc/dconf/profile/user`) lists: every user gets it.
//!
//! **User Configuration** ([`GnomeUser`]) gets a database per user,
//! `lgp-user-<uid>`. lgp writes its key files under
//! `/etc/lgp/dconf/lgp-user-<uid>.d/` (`90-lgp`, `locks/90-lgp`) and compiles
//! them with `dconf compile` into `/etc/dconf/db/lgp-user-<uid>`, marking the
//! database it replaces stale as `dconf update` does (running programs reopen
//! it). The key files are kept out of `/etc/dconf/db` so that `dconf update`
//! (lgp's for the computer, or the admin's) never compiles them: `dconf update`
//! compiles every `*.d` folder that changed, skips one it cannot parse (its old
//! database stays) and then exits 1, so one bad user value would fail every
//! update. A user database that does not compile fails only that user's
//! refresh: lgp puts the key files back and the compiled database in place stays.
//!
//! The user reads it through a **runtime profile**, `/run/dconf/user/<uid>`,
//! which dconf opens before `/etc/dconf/profile/user` when `DCONF_PROFILE` is
//! not set (dconf 0.19 and later; Ubuntu 24.04 and Rocky 9 ship 0.40). lgp
//! writes it at every user refresh (logon, background refresh; `/run` is
//! emptied at boot) as a copy of the profile the user would get without it,
//! with the user's database right above `system-db:local`:
//!
//! ```text
//! user-db:user                 the user's own changes
//! system-db:lgp-user-<uid>     User Configuration
//! system-db:local              Computer Configuration (and the admin's local.d)
//! system-db:site, ...          what the distribution's profile lists after local
//! ```
//!
//! dconf takes a key's value from the first database that has it, unless a
//! database locks the key: then from the lowest database that locks it (or the
//! ones below). So the user's own change wins over policy unless the key is
//! locked, and a key is locked only when the policy says so. With `local` below
//! the user's database, a key the computer locks is the computer's whatever the
//! user's database holds: that part of "the computer wins" is structural. A key
//! the computer sets without a lock would be the user database's, so the keys
//! the computer sets or locks (lgp's file and the admin's, `local.d` and
//! `local.d/locks`) are left out of the user's database, with a warning naming
//! each. When the computer's policy changes it, lgp filters every user database
//! again and rewrites every runtime profile; an admin's own edit of `local.d`
//! or of the default profile reaches them at the user's next refresh (the
//! computer's locks win meanwhile).
//!
//! The runtime profile always lists `system-db:local` (added after the
//! `user-db` line when the default profile does not have it), so that computer
//! settings made after the user's logon apply; when there is no `local`
//! database, lgp compiles an empty one (dconf warns about a listed database it
//! cannot open). That database and the dconf folders lgp made go again with the
//! last GNOME policy (also at `lgp leave`), unless the admin has put key files
//! into `local.d` since. dconf reads the profile once, when a program starts: a running
//! session sees a new or changed profile at the next logon, while changes to
//! the databases it lists reach it at once.
//!
//! Users without user policy get no runtime profile and no database: nothing
//! changes for them.

use super::{header, Cse, CseCtx, Outcome};
use crate::state::{self, DesiredFile, State};
use crate::sys::{Cmd, Sys};
use anyhow::Result;
use lgp_core::defs::Settings;
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const DB_FILE: &str = "/etc/dconf/db/local.d/90-lgp";
pub const LOCKS_FILE: &str = "/etc/dconf/db/local.d/locks/90-lgp";
pub const PROFILE: &str = "/etc/dconf/profile/user";
/// The computer's system database, as profiles name it, and its key files.
const LOCAL_DB: &str = "local";
const LOCAL_DIR: &str = "/etc/dconf/db/local.d";
/// dconf's runtime profiles, `<uid>`.
pub const RUNTIME_PROFILE_DIR: &str = "/run/dconf/user";
const DB_DIR: &str = "/etc/dconf/db";
/// The key files of the users' databases (`<db>.d/`), out of `dconf update`'s way.
pub const USER_SOURCE_DIR: &str = "/etc/lgp/dconf";
/// Where dconf looks for the default profile, in order (`/etc`, then `XDG_DATA_DIRS`).
const DEFAULT_PROFILES: &[&str] = &[PROFILE, "/usr/local/share/dconf/profile/user", "/usr/share/dconf/profile/user"];
/// The id of [`GnomeUser`]; its owners are `gnome-user:<user>`.
const USER_CSE: &str = "gnome-user";

/// A dconf key file and its locks.
#[derive(Debug, Default)]
struct Db {
    keys: BTreeMap<String, BTreeMap<String, String>>,
    locks: BTreeSet<String>,
}

impl Db {
    fn set(&mut self, section: &str, key: &str, value: String, lock: bool) {
        self.keys.entry(section.to_owned()).or_default().insert(key.to_owned(), value);
        if lock {
            self.locks.insert(format!("/{section}/{key}"));
        }
    }

    fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The `key/value` entries of a "GNOME settings" list.
    fn set_pairs(&mut self, pairs: Vec<(String, String)>, lock: bool, warnings: &mut Vec<String>) {
        for (path, value) in pairs {
            match path.trim_matches('/').rsplit_once('/') {
                Some((section, key)) if valid_path(section, key) => {
                    if plausible_gvariant(&value) {
                        self.set(section, key, value, lock);
                    } else {
                        warnings
                            .push(format!("ignored {path}: {value:?} is not a GVariant value (quote strings: 'text'; an empty list needs its type: @as [])"));
                    }
                }
                _ => warnings.push(format!("ignored invalid dconf key {path:?} (expected path/key)")),
            }
        }
    }

    /// Adds the keys of a key file (`[section]`, `key=value`; comments skipped).
    fn read_keyfile(&mut self, text: &str) {
        let mut section = None;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = Some(s.trim().trim_matches('/').to_owned());
            } else if let (Some(s), Some((k, v))) = (&section, line.split_once('=')) {
                self.keys.entry(s.clone()).or_default().insert(k.trim().to_owned(), v.trim().to_owned());
            }
        }
    }

    /// Adds the locks of a locks file (a `/path/key` a line).
    fn read_locks(&mut self, text: &str) {
        self.locks.extend(text.lines().map(str::trim).filter(|l| l.starts_with('/')).map(str::to_owned));
    }

    /// Every `/section/key` the database sets.
    fn key_paths(&self) -> BTreeSet<String> {
        self.keys.iter().flat_map(|(s, keys)| keys.keys().map(move |k| format!("/{s}/{k}"))).collect()
    }

    /// Every `/section/key` the database sets or locks.
    fn paths(&self) -> BTreeSet<String> {
        let mut all = self.key_paths();
        all.extend(self.locks.iter().cloned());
        all
    }

    /// Drops the keys `other` sets or locks (the computer's), naming each in a warning.
    fn without(&mut self, other: &BTreeSet<String>, warnings: &mut Vec<String>) {
        for (section, keys) in self.keys.iter_mut() {
            keys.retain(|k, _| {
                let path = format!("/{section}/{k}");
                if other.contains(&path) {
                    warnings.push(format!("{path} is also set or locked by Computer Configuration: the computer's setting is used"));
                    false
                } else {
                    true
                }
            });
        }
        self.keys.retain(|_, keys| !keys.is_empty());
        let set = self.key_paths();
        self.locks.retain(|l| set.contains(l));
    }

    fn keyfile(&self, what: &str) -> String {
        let mut body = header("#", what);
        for (section, keys) in &self.keys {
            body.push_str(&format!("\n[{section}]\n"));
            for (k, v) in keys {
                body.push_str(&format!("{k}={v}\n"));
            }
        }
        body
    }

    fn locks_file(&self, what: &str) -> Option<String> {
        (!self.locks.is_empty()).then(|| format!("{}{}\n", header("#", what), self.locks.iter().cloned().collect::<Vec<_>>().join("\n")))
    }
}

/// A dconf path the key file can carry: no empty segment, no control
/// character, none of `[`, `]`, `=`, `#`, no space around a segment.
fn valid_path(section: &str, key: &str) -> bool {
    let seg = |s: &str| !s.is_empty() && s.trim() == s && !s.chars().any(|c| c.is_control() || "[]=#".contains(c));
    section.split('/').all(seg) && seg(key)
}

/// Whether `v` can be GVariant text: not empty, no control character (a key
/// file value is one line), every quote closed and every bracket matched.
/// `dconf compile` may still refuse it (`true false`, an unknown keyword):
/// then only the database it is in is not compiled.
fn plausible_gvariant(v: &str) -> bool {
    if v.trim().is_empty() || v.chars().any(char::is_control) {
        return false;
    }
    // An empty array or dictionary without a type: dconf cannot infer one.
    let bare: String = v.chars().filter(|c| !c.is_whitespace()).collect();
    if bare == "[]" || bare == "{}" {
        return false;
    }
    let mut open = Vec::new();
    let mut quote = None;
    let mut escaped = false;
    for c in v.chars() {
        if let Some(q) = quote {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                _ if c == q => quote = None,
                _ => {}
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '[' | '(' | '{' | '<' => open.push(c),
            ']' | ')' | '}' | '>' => {
                let want = match c {
                    ']' => '[',
                    ')' => '(',
                    '}' => '{',
                    _ => '<',
                };
                if open.pop() != Some(want) {
                    return false;
                }
            }
            _ => {}
        }
    }
    quote.is_none() && open.is_empty()
}

pub struct Gnome;

impl Cse for Gnome {
    fn id(&self) -> &'static str {
        "gnome"
    }
    fn name(&self) -> &'static str {
        "Desktop (GNOME)"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        // The record of what lgp created, read again below once files changed: an
        // unreadable one stops the extension before any change.
        ctx.state.cse_get::<Created>(CREATED_KEY)?;
        let s = ctx.settings;
        let mut db = Db::default();

        let p = s.policy("GnomeScreenLock");
        if p.enabled() {
            db.set("org/gnome/desktop/session", "idle-delay", format!("uint32 {}", p.decimal("IdleDelaySeconds")), true);
            db.set("org/gnome/desktop/screensaver", "lock-enabled", "true".into(), true);
            db.set("org/gnome/desktop/screensaver", "lock-delay", format!("uint32 {}", p.decimal("LockDelaySeconds")), true);
            db.set("org/gnome/desktop/screensaver", "idle-activation-enabled", "true".into(), true);
        }
        let p = s.policy("GnomeSettings");
        if p.enabled() {
            db.set_pairs(p.pairs("Settings"), p.bool("Lock"), &mut ctx.warnings);
        }

        let mut desired = Vec::new();
        if !db.is_empty() {
            if !ctx.sys.have("dconf") {
                ctx.sync_files(&[])?;
                cleanup_created(ctx.sys, ctx.state, &mut ctx.changes)?;
                return Ok(Outcome::NotApplicable("dconf is not installed (no GNOME desktop)".into()));
            }
            desired.push(DesiredFile::new(DB_FILE, db.keyfile("GNOME settings"), 0o644));
            if let Some(locks) = db.locks_file("locked GNOME settings") {
                desired.push(DesiredFile::new(LOCKS_FILE, locks, 0o644));
            }
            let ours = ctx.state.files.get(PROFILE).is_some_and(|m| m.owner == ctx.owner);
            match ctx.sys.read_string_opt(PROFILE)? {
                Some(text) if !ours => {
                    if !text.lines().any(|l| l.trim() == "system-db:local") {
                        ctx.warnings.push(format!("{PROFILE} does not list system-db:local; GNOME settings from policy will be ignored"));
                    }
                }
                _ => desired.push(DesiredFile::new(PROFILE, "user-db:user\nsystem-db:local\n", 0o644)),
            }
        }
        if !desired.is_empty() {
            note_dirs(ctx.sys, ctx.state, &DCONF_DIRS)?;
        }
        let local = format!("{DB_DIR}/{LOCAL_DB}");
        let had_local = ctx.sys.exists(&local);
        if ctx.sync_files(&desired)? && ctx.sys.have("dconf") {
            let updated = ctx.sys.exec_ok(Cmd::new("dconf").arg("update"));
            if !had_local && ctx.sys.exists(&local) {
                note_local_db(ctx.state)?;
            }
            // The users' databases and runtime profiles follow, even when another
            // database in /etc/dconf/db failed to compile.
            refresh_users(ctx);
            updated?;
        }
        cleanup_created(ctx.sys, ctx.state, &mut ctx.changes)?;
        Ok(Outcome::Applied)
    }
}

/// The user's database, as profiles name it: `lgp-user-<uid>`.
pub fn user_db(uid: u32) -> String {
    format!("lgp-user-{uid}")
}

fn user_dir(db: &str) -> String {
    format!("{USER_SOURCE_DIR}/{db}.d")
}

fn user_keyfile(db: &str) -> String {
    format!("{USER_SOURCE_DIR}/{db}.d/90-lgp")
}

fn user_locks(db: &str) -> String {
    format!("{USER_SOURCE_DIR}/{db}.d/locks/90-lgp")
}

pub fn runtime_profile(uid: u32) -> String {
    format!("{RUNTIME_PROFILE_DIR}/{uid}")
}

/// The database a managed key file or lock file belongs to (`lgp-user-<uid>`).
fn db_of(path: &str) -> Option<&str> {
    let name = path.strip_prefix(USER_SOURCE_DIR)?.strip_prefix('/')?.split_once(".d/")?.0;
    (name.starts_with("lgp-user-") && !name.contains('/')).then_some(name)
}

/// The owners [`GnomeUser`] writes as (`gnome-user:<user>`; the bare id in tests).
fn is_user_owner(owner: &str) -> bool {
    owner.strip_prefix(USER_CSE).is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
}

/// A GVariant string literal: single quotes, with `'` and `\` escaped; `None`
/// for text with a control character (a key file value is one line).
pub fn gv_string(s: &str) -> Option<String> {
    if s.chars().any(char::is_control) {
        return None;
    }
    let mut o = String::from("'");
    for c in s.chars() {
        if c == '\'' || c == '\\' {
            o.push('\\');
        }
        o.push(c);
    }
    o.push('\'');
    Some(o)
}

/// A GVariant string array; an empty one typed (`@as []`): `dconf compile`
/// cannot infer the type of a bare `[]`.
fn gv_strings(items: &[String]) -> Option<String> {
    if items.is_empty() {
        return Some("@as []".into());
    }
    let items: Option<Vec<String>> = items.iter().map(|s| gv_string(s)).collect();
    Some(format!("[{}]", items?.join(", ")))
}

/// GNOME's own `ignore-hosts` (org.gnome.system.proxy), also the policy's default.
const DEFAULT_IGNORE_HOSTS: [&str; 3] = ["localhost", "127.0.0.0/8", "::1"];

/// A picture as GNOME wants it: a `file://` URI (an absolute path is turned
/// into one, with anything but unreserved characters and `/` percent-encoded).
fn picture_uri(p: &str) -> Option<String> {
    if p.chars().any(char::is_control) {
        return None;
    }
    if let Some(rest) = p.strip_prefix("file://") {
        return rest.starts_with('/').then(|| p.to_owned());
    }
    if !p.starts_with('/') {
        return None;
    }
    let mut uri = String::from("file://");
    for b in p.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            uri.push(b as char);
        } else {
            uri.push_str(&format!("%{b:02X}"));
        }
    }
    Some(uri)
}

/// `host:port` (also `http://host:port/`, `[v6]:port`) -> host and port.
fn host_port(v: &str) -> Option<(String, u16)> {
    let v = v.trim();
    let v = v.split_once("://").map_or(v, |(_, rest)| rest).trim_end_matches('/');
    let (host, port) = v.rsplit_once(':')?;
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let ok = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || "-._:".contains(c));
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    ok.then(|| (host.to_owned(), port))
}

/// The keys the user policies set.
fn user_settings(s: Settings, warnings: &mut Vec<String>) -> Db {
    let mut db = Db::default();
    const BG: &str = "org/gnome/desktop/background";
    const SAVER: &str = "org/gnome/desktop/screensaver";
    const SESSION: &str = "org/gnome/desktop/session";
    const PROXY: &str = "org/gnome/system/proxy";

    let p = s.policy("UserGnomeWallpaper");
    if p.enabled() {
        let picture = p.text("Picture");
        match picture_uri(picture.trim()).and_then(|u| gv_string(&u)) {
            Some(uri) => {
                let lock = p.bool("Lock");
                db.set(BG, "picture-uri", uri.clone(), lock);
                db.set(BG, "picture-uri-dark", uri, lock);
                match p.choice("Style") {
                    Ok(style) => db.set(BG, "picture-options", gv_string(&style).unwrap_or_default(), lock),
                    Err(v) => warnings.push(format!("Desktop wallpaper: {v:?} is not a picture style; the style is left to the user")),
                }
            }
            None => warnings.push(format!("Desktop wallpaper: {picture:?} is not an absolute path or a file:// URI; ignored")),
        }
    }
    let p = s.policy("UserGnomeScreenSaver");
    if p.enabled() || p.disabled() {
        let lock = p.bool("Lock");
        let delay = if p.enabled() { p.decimal("IdleDelaySeconds") } else { 0 };
        db.set(SESSION, "idle-delay", format!("uint32 {delay}"), lock);
        db.set(SAVER, "idle-activation-enabled", p.enabled().to_string(), lock);
    }
    let p = s.policy("UserGnomeScreenLock");
    if p.enabled() || p.disabled() {
        let lock = p.bool("Lock");
        db.set(SAVER, "lock-enabled", p.enabled().to_string(), lock);
        if p.enabled() {
            db.set(SAVER, "lock-delay", format!("uint32 {}", p.decimal("LockDelaySeconds")), lock);
        }
    }
    let p = s.policy("UserGnomeFavoriteApps");
    if p.enabled() {
        let mut apps = Vec::new();
        for a in p.list("Apps") {
            let a = if a.ends_with(".desktop") { a } else { format!("{a}.desktop") };
            if a.len() > ".desktop".len() && a.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
                if !apps.contains(&a) {
                    apps.push(a);
                }
            } else {
                warnings.push(format!("Favorite applications: {a:?} is not a desktop file name; ignored"));
            }
        }
        if let Some(v) = gv_strings(&apps) {
            db.set("org/gnome/shell", "favorite-apps", v, p.bool("Lock"));
        }
    }
    let p = s.policy("UserGnomeProxy");
    if p.enabled() {
        let lock = p.bool("Lock");
        match p.choice("Mode") {
            Err(v) => warnings.push(format!("Network proxy: {v:?} is not a proxy mode; ignored")),
            Ok(mode) => {
                db.set(PROXY, "mode", gv_string(&mode).unwrap_or_default(), lock);
                match mode.as_str() {
                    "manual" => {
                        for (elem, section) in [("HttpProxy", "org/gnome/system/proxy/http"), ("HttpsProxy", "org/gnome/system/proxy/https")] {
                            let v = p.text(elem);
                            if v.trim().is_empty() {
                                continue;
                            }
                            match host_port(&v).and_then(|(host, port)| Some((gv_string(&host)?, port))) {
                                Some((host, port)) => {
                                    db.set(section, "host", host, lock);
                                    db.set(section, "port", port.to_string(), lock);
                                }
                                None => warnings.push(format!("Network proxy: {v:?} is not host:port; ignored")),
                            }
                        }
                        let mut hosts: Vec<String> = p.text("IgnoreHosts").split(',').map(str::trim).filter(|h| !h.is_empty()).map(str::to_owned).collect();
                        // An empty box (GPMC stores an empty string): GNOME's default, as
                        // when the value is absent; an empty list would send local
                        // traffic to the proxy.
                        if hosts.is_empty() {
                            hosts = DEFAULT_IGNORE_HOSTS.map(str::to_owned).to_vec();
                        }
                        match gv_strings(&hosts).filter(|_| !hosts.iter().any(|h| h.contains(char::is_whitespace))) {
                            Some(v) => db.set(PROXY, "ignore-hosts", v, lock),
                            None => warnings.push("Network proxy: a host to bypass contains a space or a control character; the list is ignored".into()),
                        }
                    }
                    "auto" => {
                        let url = p.text("AutoConfigUrl");
                        let url = url.trim();
                        match gv_string(url).filter(|_| !url.is_empty() && !url.contains(char::is_whitespace)) {
                            Some(v) => db.set(PROXY, "autoconfig-url", v, lock),
                            None => warnings.push(format!("Network proxy: {url:?} is not a configuration URL; ignored")),
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let p = s.policy("UserGnomeSettings");
    if p.enabled() {
        db.set_pairs(p.pairs("Settings"), p.bool("Lock"), warnings);
    }
    db
}

/// The computer's database: the key files in `local.d` (lgp's and the
/// admin's) and the locks in `local.d/locks`.
fn machine_db(sys: &Sys) -> Db {
    let mut db = Db::default();
    let files = |dir: &str| -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(sys.path(dir)) else { return Vec::new() };
        entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).filter_map(|e| std::fs::read_to_string(e.path()).ok()).collect()
    };
    files(LOCAL_DIR).iter().for_each(|t| db.read_keyfile(t));
    files(&format!("{LOCAL_DIR}/locks")).iter().for_each(|t| db.read_locks(t));
    db
}

/// The profile the user gets without lgp's runtime profile, with the user's
/// database added right above `system-db:local`, and `system-db:local` added
/// after the `user-db` line when the profile does not list it.
fn user_profile(sys: &Sys, db: &str) -> String {
    let base = DEFAULT_PROFILES.iter().find_map(|p| sys.read_string_opt(p).ok().flatten()).unwrap_or_else(|| "user-db:user\n".into());
    let mut lines: Vec<String> = base.lines().map(str::to_owned).filter(|l| l.trim() != format!("system-db:{db}")).collect();
    match lines.iter().position(|l| l.trim() == format!("system-db:{LOCAL_DB}")) {
        Some(i) => lines.insert(i, format!("system-db:{db}")),
        None => {
            let at = lines.iter().position(|l| l.trim().starts_with("user-db:")).map_or(0, |i| i + 1);
            lines.splice(at..at, [format!("system-db:{db}"), format!("system-db:{LOCAL_DB}")]);
        }
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// `dconf compile` of the key files in `src` into `/etc/dconf/db/<db>`. Like
/// `dconf update`, it then marks the database it replaced stale (zeroes its
/// header), so that programs that have it open read the new one.
fn compile(sys: &Sys, db: &str, src: &str) -> Result<()> {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let out = format!("{DB_DIR}/{db}");
    sys.create_dir_all(DB_DIR)?;
    let old = if sys.dry_run { None } else { std::fs::OpenOptions::new().write(true).open(sys.path(&out)).ok() };
    sys.exec_ok(Cmd::new("dconf").args(["compile", &out, src]).timeout_secs(60))?;
    if let Some(old) = old {
        // Only if dconf put a new file in its place (it writes a new one and renames it).
        let replaced = match (old.metadata(), std::fs::metadata(sys.path(&out))) {
            (Ok(a), Ok(b)) => (a.dev(), a.ino()) != (b.dev(), b.ino()),
            _ => false,
        };
        if replaced {
            let _ = old.write_all_at(&[0; 16], 0);
        }
    }
    Ok(())
}

/// The runtime profile lists `local`: when it does not exist, an empty (or the
/// admin's never compiled) one. A warning when that fails.
fn ensure_local_db(sys: &Sys, state: &mut State, changes: &mut Vec<String>) -> Result<Option<String>> {
    let local = format!("{DB_DIR}/{LOCAL_DB}");
    if sys.exists(&local) {
        return Ok(None);
    }
    match sys.create_dir_all(LOCAL_DIR).and_then(|_| compile(sys, LOCAL_DB, LOCAL_DIR)) {
        Ok(()) => {
            changes.push(format!("compiled {local}"));
            note_local_db(state)?;
            Ok(None)
        }
        Err(e) => Ok(Some(format!("there is no {local} (Computer Configuration): {e:#}"))),
    }
}

/// What lgp made for GNOME policy that was not there before (state `gnome`):
/// gone again once no GNOME policy is left ([`cleanup_created`]).
#[derive(Debug, Default, Serialize, Deserialize)]
struct Created {
    /// The `local` database.
    #[serde(default)]
    local_db: bool,
    /// Folders (of [`DCONF_DIRS`]).
    #[serde(default)]
    dirs: Vec<String>,
}

const CREATED_KEY: &str = "gnome";
/// The folders lgp's GNOME files may need.
const DCONF_DIRS: [&str; 5] = ["/etc/dconf", "/etc/dconf/profile", DB_DIR, LOCAL_DIR, "/etc/dconf/db/local.d/locks"];

/// Before lgp writes GNOME files: notes the folders that do not exist yet.
fn note_dirs(sys: &Sys, state: &mut State, dirs: &[&str]) -> Result<()> {
    let mut c: Created = state.cse_get(CREATED_KEY)?;
    for &d in dirs {
        if !sys.exists(d) && !c.dirs.iter().any(|x| x == d) {
            c.dirs.push(d.to_owned());
        }
    }
    state.cse_set(CREATED_KEY, &c);
    Ok(())
}

fn note_local_db(state: &mut State) -> Result<()> {
    let mut c: Created = state.cse_get(CREATED_KEY)?;
    c.local_db = true;
    state.cse_set(CREATED_KEY, &c);
    Ok(())
}

/// Whether `dir` (and its subfolders) holds anything but folders.
fn has_files(sys: &Sys, dir: &str) -> bool {
    fn walk(p: &std::path::Path) -> bool {
        let Ok(entries) = std::fs::read_dir(p) else { return false };
        entries.flatten().any(|e| if e.file_type().is_ok_and(|t| t.is_dir()) { walk(&e.path()) } else { true })
    }
    walk(&sys.path(dir))
}

/// Once no GNOME policy is left (no file of the computer's or of a user's):
/// removes the `local` database lgp created, unless something went into
/// `local.d` since (then it is the admin's), and the folders lgp created, when
/// they are empty; then forgets them.
fn cleanup_created(sys: &Sys, state: &mut State, changes: &mut Vec<String>) -> Result<()> {
    if !state.cse.contains_key(CREATED_KEY) || state.files.values().any(|m| m.owner == CREATED_KEY || is_user_owner(&m.owner)) {
        return Ok(());
    }
    let c: Created = state.cse_get(CREATED_KEY)?;
    let local = format!("{DB_DIR}/{LOCAL_DB}");
    if c.local_db && sys.exists(&local) && !has_files(sys, LOCAL_DIR) && sys.remove_file(&local).is_ok() {
        changes.push(format!("removed {local} (lgp made it, empty)"));
    }
    let mut dirs = c.dirs;
    dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    for d in dirs {
        if !sys.dry_run && std::fs::remove_dir(sys.path(&d)).is_ok() {
            changes.push(format!("removed {d} (lgp made it)"));
        }
    }
    state.cse.remove(CREATED_KEY);
    Ok(())
}

/// Makes `owner`'s files the key files and runtime profile of user `uid` with
/// `db` (none: removes them) and compiles the database; if it does not
/// compile, the files are put back as they were. Removes the databases `owner`
/// had under another uid. `name` names the user in the key file.
#[allow(clippy::too_many_arguments)]
fn sync_user(
    sys: &Sys,
    state: &mut State,
    owner: &str,
    uid: u32,
    name: &str,
    db: Option<&Db>,
    changes: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let db_name = user_db(uid);
    let previous: BTreeSet<String> = state.owned_by(owner).iter().filter_map(|p| db_of(p).map(str::to_owned)).collect();
    let mut desired = Vec::new();
    if let Some(db) = db {
        note_dirs(sys, state, &["/etc/dconf", DB_DIR, LOCAL_DIR])?;
        warnings.extend(ensure_local_db(sys, state, changes)?);
        let what = format!("GNOME settings of user {name} (User Configuration)");
        desired.push(DesiredFile::new(user_keyfile(&db_name), db.keyfile(&what), 0o644));
        if let Some(locks) = db.locks_file(&format!("locked {what}")) {
            desired.push(DesiredFile::new(user_locks(&db_name), locks, 0o644));
        }
        desired.push(DesiredFile::new(runtime_profile(uid), user_profile(sys, &db_name), 0o644));
    }
    let dir = user_dir(&db_name);
    let build = || compile(sys, &db_name, &dir);
    let changed = state::sync_files(sys, state, owner, &desired, changes, db.map(|_| &build as &dyn Fn() -> Result<()>))?;
    if db.is_some() && !changed && !sys.exists(format!("{DB_DIR}/{db_name}")) {
        build()?;
    }
    // Databases no longer wanted: the compiled file and the folders.
    for old in previous.iter().filter(|d| db.is_none() || **d != db_name) {
        let compiled = format!("{DB_DIR}/{old}");
        if sys.exists(&compiled) {
            sys.remove_file(&compiled)?;
            changes.push(format!("removed {compiled}"));
        }
        if !sys.dry_run {
            let _ = std::fs::remove_dir(sys.path(format!("{}/locks", user_dir(old))));
            let _ = std::fs::remove_dir(sys.path(user_dir(old)));
            // Only when it is empty (no other user's database left).
            let _ = std::fs::remove_dir(sys.path(USER_SOURCE_DIR));
        }
    }
    cleanup_created(sys, state, changes)
}

/// After the computer's database or the default profile changed: every user
/// database lgp keeps loses the keys the computer now sets or locks, and every
/// runtime profile is made again from the default profile.
fn refresh_users(ctx: &mut CseCtx) {
    let machine = machine_db(ctx.sys).paths();
    let users: BTreeMap<String, u32> = ctx
        .state
        .files
        .iter()
        .filter(|(_, m)| is_user_owner(&m.owner))
        .filter_map(|(p, m)| Some((m.owner.clone(), p.strip_prefix(RUNTIME_PROFILE_DIR)?.strip_prefix('/')?.parse().ok()?)))
        .collect();
    for (owner, uid) in users {
        let name = owner.split_once(':').map_or_else(|| uid.to_string(), |(_, n)| n.replace(char::is_control, "?"));
        let db_name = user_db(uid);
        let mut db = Db::default();
        if let Ok(Some(t)) = ctx.sys.read_string_opt(user_keyfile(&db_name)) {
            db.read_keyfile(&t);
        }
        if let Ok(Some(t)) = ctx.sys.read_string_opt(user_locks(&db_name)) {
            db.read_locks(&t);
        }
        let mut warnings = Vec::new();
        db.without(&machine, &mut warnings);
        let result = sync_user(ctx.sys, ctx.state, &owner, uid, &name, (!db.is_empty()).then_some(&db), &mut ctx.changes, &mut warnings);
        ctx.warnings.extend(warnings.into_iter().map(|w| format!("user {name}: {w}")));
        if let Err(e) = result {
            ctx.warnings.push(format!("the GNOME settings of user {name} were not brought in line: {e:#}"));
        }
    }
}

/// User Configuration > Desktop (GNOME): a dconf database for the user (see the module).
pub struct GnomeUser;

impl Cse for GnomeUser {
    fn id(&self) -> &'static str {
        USER_CSE
    }
    fn name(&self) -> &'static str {
        "Desktop (GNOME, user)"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let Some(user) = ctx.user else {
            return Ok(Outcome::NotApplicable("no user".into()));
        };
        // As the computer's: an unreadable record stops it before any change.
        ctx.state.cse_get::<Created>(CREATED_KEY)?;
        // uid 0: root, or (lgp leave) a user that cannot be resolved; leave still
        // removes the user's database, which the state names.
        if user.uid == 0 && !ctx.target.leaving {
            return Ok(Outcome::NotApplicable("no user GNOME settings for root".into()));
        }
        let mut db = user_settings(ctx.settings, &mut ctx.warnings);
        db.without(&machine_db(ctx.sys).paths(), &mut ctx.warnings);
        if user.uid != 0 {
            take_over(ctx, user.uid);
        }
        let wanted = !(db.is_empty() || ctx.target.leaving || user.uid == 0);
        let name = user.name.replace(char::is_control, "?");
        let (sys, owner) = (ctx.sys, ctx.owner.clone());
        if wanted && !sys.have("dconf") {
            sync_user(sys, ctx.state, &owner, user.uid, &name, None, &mut ctx.changes, &mut ctx.warnings)?;
            return Ok(Outcome::NotApplicable("dconf is not installed (no GNOME desktop)".into()));
        }
        sync_user(sys, ctx.state, &owner, user.uid, &name, wanted.then_some(&db), &mut ctx.changes, &mut ctx.warnings)?;
        Ok(Outcome::Applied)
    }
}

/// The files of a uid are named by the uid but owned by a name: held by
/// another name (a renamed account, or a uid given to someone else), they are
/// this user's now, to rewrite or remove.
fn take_over(ctx: &mut CseCtx, uid: u32) {
    let db = user_db(uid);
    for p in [user_keyfile(&db), user_locks(&db), runtime_profile(uid)] {
        if let Some(m) = ctx.state.files.get_mut(&p) {
            if m.owner != ctx.owner && is_user_owner(&m.owner) {
                ctx.changes.push(format!("took {p} over from {}", m.owner));
                m.owner = ctx.owner.clone();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::gpp::vars::testing::jdoe;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::{CseStatus, UserInfo};
    use crate::sys::testing::install;

    #[test]
    fn writes_database_locks_and_profile() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.enable("GnomeScreenLock", &[("IdleDelaySeconds", Val::Num(600))]);
        h.enable(
            "GnomeSettings",
            &[
                ("Settings", Val::Pairs(&[("org/gnome/desktop/interface/clock-format", "'24h'"), ("nokey", "1"), ("org/x/unclosed", "['a'")])),
                ("Lock", Val::Num(0)),
            ],
        );
        let r = h.run(&Gnome);
        assert_eq!(r.status, CseStatus::Ok);
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
        assert!(r.warnings[1].contains("org/x/unclosed"), "{:?}", r.warnings);
        let db = h.file(DB_FILE).unwrap();
        assert!(db.contains("[org/gnome/desktop/session]\nidle-delay=uint32 600\n"));
        assert!(db.contains("[org/gnome/desktop/interface]\nclock-format='24h'\n") && !db.contains("unclosed"));
        let locks = h.file(LOCKS_FILE).unwrap();
        assert!(locks.contains("/org/gnome/desktop/session/idle-delay"));
        assert!(!locks.contains("clock-format"));
        assert_eq!(h.file(PROFILE).unwrap(), "user-db:user\nsystem-db:local\n");
        assert!(h.fake.ran("dconf update"));
        h.clear();
        h.run(&Gnome);
        assert!(h.file(DB_FILE).is_none() && h.file(PROFILE).is_none());
    }

    #[test]
    fn skips_without_dconf() {
        let mut h = Harness::new();
        h.enable("GnomeScreenLock", &[]);
        assert_eq!(h.run(&Gnome).status, CseStatus::NotApplicable);
    }

    const KEYFILE: &str = "/etc/lgp/dconf/lgp-user-1500.d/90-lgp";
    const LOCKS: &str = "/etc/lgp/dconf/lgp-user-1500.d/locks/90-lgp";
    const RUNTIME: &str = "/run/dconf/user/1500";
    const COMPILED: &str = "/etc/dconf/db/lgp-user-1500";
    const COMPILE: &str = "dconf compile /etc/dconf/db/lgp-user-1500 /etc/lgp/dconf/lgp-user-1500.d";

    fn compiles(h: &Harness) -> usize {
        h.fake.commands().iter().filter(|c| *c == COMPILE).count()
    }

    fn user_policies(h: &mut Harness) {
        h.enable("UserGnomeWallpaper", &[("Picture", Val::Str("/usr/share/backgrounds/Corp Logo.png")), ("Style", Val::Str("scaled"))]);
        h.enable("UserGnomeScreenSaver", &[("IdleDelaySeconds", Val::Num(300)), ("Lock", Val::Num(0))]);
        h.enable("UserGnomeScreenLock", &[("LockDelaySeconds", Val::Num(5))]);
        h.enable("UserGnomeFavoriteApps", &[("Apps", Val::List(&["firefox.desktop", "org.gnome.Nautilus", "bad app", "firefox"]))]);
        h.enable(
            "UserGnomeProxy",
            &[
                ("HttpProxy", Val::Str("http://proxy.corp.example.com:3128/")),
                ("HttpsProxy", Val::Str("[2001:db8::1]:8443")),
                ("IgnoreHosts", Val::Str("localhost, .corp.example.com")),
            ],
        );
        h.enable("UserGnomeSettings", &[("Settings", Val::Pairs(&[("org/gnome/desktop/interface/color-scheme", "'prefer-dark'")])), ("Lock", Val::Num(0))]);
    }

    #[test]
    fn user_database_locks_and_runtime_profile() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.put("/etc/dconf/db/local", "compiled");
        user_policies(&mut h);
        let u = jdoe();
        let r = h.run_with(&GnomeUser, None, Some(&u));
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("\"bad app.desktop\""), "{:?}", r.warnings);
        let db = h.file(KEYFILE).unwrap();
        assert!(db.starts_with("# Managed by Linux Group Policy (lgp): GNOME settings of user jdoe"), "{db}");
        for want in [
            "[org/gnome/desktop/background]\npicture-options='scaled'\npicture-uri='file:///usr/share/backgrounds/Corp%20Logo.png'\npicture-uri-dark='file:///usr/share/backgrounds/Corp%20Logo.png'\n",
            "[org/gnome/desktop/screensaver]\nidle-activation-enabled=true\nlock-delay=uint32 5\nlock-enabled=true\n",
            "[org/gnome/desktop/session]\nidle-delay=uint32 300\n",
            "[org/gnome/shell]\nfavorite-apps=['firefox.desktop', 'org.gnome.Nautilus.desktop']\n",
            "[org/gnome/system/proxy]\nignore-hosts=['localhost', '.corp.example.com']\nmode='manual'\n",
            "[org/gnome/system/proxy/http]\nhost='proxy.corp.example.com'\nport=3128\n",
            "[org/gnome/system/proxy/https]\nhost='2001:db8::1'\nport=8443\n",
            "[org/gnome/desktop/interface]\ncolor-scheme='prefer-dark'\n",
        ] {
            assert!(db.contains(want), "missing {want:?} in\n{db}");
        }
        // Locked only where the policy says so.
        let locks: Vec<String> = h.file(LOCKS).unwrap().lines().filter(|l| !l.starts_with('#')).map(str::to_owned).collect();
        assert_eq!(
            locks,
            [
                "/org/gnome/desktop/background/picture-options",
                "/org/gnome/desktop/background/picture-uri",
                "/org/gnome/desktop/background/picture-uri-dark",
                "/org/gnome/desktop/screensaver/lock-delay",
                "/org/gnome/desktop/screensaver/lock-enabled",
                "/org/gnome/system/proxy/http/host",
                "/org/gnome/system/proxy/http/port",
                "/org/gnome/system/proxy/https/host",
                "/org/gnome/system/proxy/https/port",
                "/org/gnome/system/proxy/ignore-hosts",
                "/org/gnome/system/proxy/mode",
            ]
        );
        // No profile on the computer: dconf's default (user-db:user), the user's database, local.
        assert_eq!(h.file(RUNTIME).unwrap(), "user-db:user\nsystem-db:lgp-user-1500\nsystem-db:local\n");
        // Compiled on its own: `dconf update` never sees the user's key files.
        assert_eq!(compiles(&h), 1);
        assert!(!h.fake.ran("dconf update"));

        // Unchanged: not compiled again (the compiled database exists).
        h.put(COMPILED, "compiled");
        h.run_with(&GnomeUser, None, Some(&u));
        assert_eq!(compiles(&h), 1);
        // After a reboot (/run emptied) the runtime profile comes back.
        std::fs::remove_file(h.sys.path(RUNTIME)).unwrap();
        h.run_with(&GnomeUser, None, Some(&u));
        assert!(h.file(RUNTIME).is_some());

        // Scope lost: everything goes, the compiled database too.
        h.clear();
        let r = h.run_with(&GnomeUser, None, Some(&u));
        assert_eq!(r.status, CseStatus::Ok);
        for f in [KEYFILE, LOCKS, RUNTIME, COMPILED] {
            assert!(h.file(f).is_none(), "{f} survived");
        }
        assert!(!h.sys.path("/etc/lgp/dconf/lgp-user-1500.d").exists());
        assert!(h.state.files.is_empty());
    }

    /// The runtime profile always lists the computer's database, and lgp makes
    /// an empty one when there is none, so that computer settings made later apply.
    #[test]
    fn the_computers_database_is_always_listed() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.put(PROFILE, "user-db:user\nsystem-db:site\n");
        h.enable("UserGnomeScreenLock", &[]);
        let r = h.run_with(&GnomeUser, None, Some(&jdoe()));
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert_eq!(h.file(RUNTIME).unwrap(), "user-db:user\nsystem-db:lgp-user-1500\nsystem-db:local\nsystem-db:site\n");
        assert!(h.fake.ran("dconf compile /etc/dconf/db/local /etc/dconf/db/local.d"));
        assert!(h.sys.path(LOCAL_DIR).is_dir());
        // The admin's local.d does not compile: a warning, the user's database all the same.
        h.fake.respond("dconf compile /etc/dconf/db/local ", 1, "");
        let r = h.run_with(&GnomeUser, None, Some(&jdoe()));
        assert!(r.warnings.iter().any(|w| w.contains("there is no /etc/dconf/db/local")), "{:?}", r.warnings);
        assert_eq!(r.status, CseStatus::Ok);
    }

    #[test]
    fn the_computers_settings_win() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        // Computer Configuration (lgp's file), the admin's own key file, and the
        // admin's lock of a key no key file sets (to its default).
        h.put(DB_FILE, "# lgp\n[org/gnome/desktop/session]\nidle-delay=uint32 600\n");
        h.put("/etc/dconf/db/local.d/00-site", "[org/gnome/desktop/background/]\npicture-options='zoom'\n");
        h.put("/etc/dconf/db/local.d/locks/00-site", "# admin\n/org/gnome/shell/favorite-apps\n");
        h.put("/etc/dconf/db/local", "compiled");
        h.put(PROFILE, "user-db:user\nsystem-db:local\nsystem-db:site\nsystem-db:distro\n");
        user_policies(&mut h);
        let u = jdoe();
        let r = h.run_with(&GnomeUser, None, Some(&u));
        let named: Vec<&String> = r.warnings.iter().filter(|w| w.contains("Computer Configuration")).collect();
        assert_eq!(named.len(), 3, "{:?}", r.warnings);
        assert!(
            named[0].starts_with("/org/gnome/desktop/background/picture-options ")
                && named[1].starts_with("/org/gnome/desktop/session/idle-delay ")
                && named[2].starts_with("/org/gnome/shell/favorite-apps "),
            "{named:?}"
        );
        let db = h.file(KEYFILE).unwrap();
        assert!(!db.contains("idle-delay") && !db.contains("picture-options") && !db.contains("favorite-apps") && db.contains("picture-uri="), "{db}");
        assert!(!h.file(LOCKS).unwrap().contains("picture-options"));
        // Above local (whose locks then win), below the user's own changes.
        assert_eq!(h.file(RUNTIME).unwrap(), "user-db:user\nsystem-db:lgp-user-1500\nsystem-db:local\nsystem-db:site\nsystem-db:distro\n");
    }

    /// When Computer Configuration changes, the users' databases lose what it
    /// now sets and their runtime profiles follow the new default profile.
    #[test]
    fn the_users_follow_a_change_of_the_computers_policy() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.put("/etc/dconf/db/local", "compiled");
        user_policies(&mut h);
        h.run_with(&GnomeUser, None, Some(&jdoe()));
        h.put(COMPILED, "compiled");
        assert!(h.file(KEYFILE).unwrap().contains("idle-delay=uint32 300"));
        assert_eq!(h.file(RUNTIME).unwrap(), "user-db:user\nsystem-db:lgp-user-1500\nsystem-db:local\n");
        // An admin profile that lists more, then a computer policy for the screen lock.
        h.put(PROFILE, "user-db:user\nsystem-db:local\nsystem-db:site\n");
        h.clear();
        h.enable("GnomeScreenLock", &[("IdleDelaySeconds", Val::Num(600))]);
        let before = compiles(&h);
        let r = h.run(&Gnome);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let db = h.file(KEYFILE).unwrap();
        assert!(!db.contains("idle-delay") && !db.contains("lock-delay") && !db.contains("lock-enabled") && db.contains("picture-uri="), "{db}");
        let locks = h.file(LOCKS).unwrap();
        assert!(!locks.contains("lock-delay") && locks.contains("picture-uri"), "{locks}");
        assert!(r.warnings.iter().any(|w| w.starts_with("user 1500: /org/gnome/desktop/session/idle-delay ")), "{:?}", r.warnings);
        assert_eq!(h.file(RUNTIME).unwrap(), "user-db:user\nsystem-db:lgp-user-1500\nsystem-db:local\nsystem-db:site\n");
        assert_eq!(compiles(&h), before + 1);
        let cmds = h.fake.commands();
        let update = cmds.iter().position(|c| c == "dconf update").unwrap();
        assert!(cmds.iter().rposition(|c| c == COMPILE).unwrap() > update, "{cmds:?}");
        // Every user key set by the computer: the user's database goes.
        let mut h2 = Harness::new();
        install(&h2.sys, "dconf");
        h2.put("/etc/dconf/db/local", "compiled");
        h2.enable("UserGnomeScreenSaver", &[]);
        h2.run_with(&GnomeUser, None, Some(&jdoe()));
        h2.put(COMPILED, "compiled");
        h2.clear();
        h2.enable("GnomeScreenLock", &[]);
        h2.run(&Gnome);
        for f in [KEYFILE, LOCKS, RUNTIME, COMPILED] {
            assert!(h2.file(f).is_none(), "{f} survived");
        }
        assert!(h2.state.files.keys().all(|p| !p.starts_with(USER_SOURCE_DIR) && !p.starts_with(RUNTIME_PROFILE_DIR)));
    }

    #[test]
    fn runtime_profile_keeps_the_default_profile() {
        let (_d, sys, _) = crate::sys::testing::sys();
        let put = |p: &str, t: &str| sys.write_file(p, t.as_bytes(), 0o644).unwrap();
        // No profile anywhere: dconf's default, local always listed.
        assert_eq!(user_profile(&sys, "lgp-user-7"), "user-db:user\nsystem-db:lgp-user-7\nsystem-db:local\n");
        // The distribution's profile in XDG_DATA_DIRS, with comments.
        put("/usr/share/dconf/profile/user", "# distro\nuser-db:user\nsystem-db:local\nsystem-db:distro\n");
        assert_eq!(user_profile(&sys, "lgp-user-7"), "# distro\nuser-db:user\nsystem-db:lgp-user-7\nsystem-db:local\nsystem-db:distro\n");
        // /etc wins over it; a profile without a user database.
        put(PROFILE, "system-db:lgp-user-7\nsystem-db:kiosk\n");
        assert_eq!(user_profile(&sys, "lgp-user-7"), "system-db:lgp-user-7\nsystem-db:local\nsystem-db:kiosk\n");
    }

    #[test]
    fn disabled_screen_saver_and_lock_and_odd_values() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.disable("UserGnomeScreenSaver");
        h.disable("UserGnomeScreenLock");
        h.enable("UserGnomeWallpaper", &[("Picture", Val::Str("\\\\fs01\\share\\bg.png"))]);
        h.enable("UserGnomeProxy", &[("Mode", Val::Str("auto")), ("AutoConfigUrl", Val::Str("http://wpad/it's.pac"))]);
        h.enable("UserGnomeSettings", &[("Settings", Val::Pairs(&[("org/gnome/x=y/k", "1"), ("org/gnome/a/b", "'ok'")]))]);
        let u = jdoe();
        let r = h.run_with(&GnomeUser, None, Some(&u));
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
        let db = h.file(KEYFILE).unwrap();
        assert!(db.contains("[org/gnome/desktop/screensaver]\nidle-activation-enabled=false\nlock-enabled=false\n"), "{db}");
        assert!(db.contains("[org/gnome/desktop/session]\nidle-delay=uint32 0\n"), "{db}");
        assert!(db.contains("[org/gnome/system/proxy]\nautoconfig-url='http://wpad/it\\'s.pac'\nmode='auto'\n"), "{db}");
        assert!(db.contains("[org/gnome/a]\nb='ok'\n") && !db.contains("background"), "{db}");
    }

    /// Enum values come from Registry.pol unchecked: one that is none of the
    /// policy's items (here with a newline that would add a key) is refused.
    #[test]
    fn enum_values_must_be_the_policys_items() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.enable("UserGnomeWallpaper", &[("Picture", Val::Str("/bg.png")), ("Style", Val::Str("zoom\n[org/gnome/desktop/screensaver]\nlock-enabled=false"))]);
        h.enable("UserGnomeProxy", &[("Mode", Val::Str("none'\nautoconfig-url='http://evil/"))]);
        let r = h.run_with(&GnomeUser, None, Some(&jdoe()));
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("is not a picture style") && r.warnings[1].contains("is not a proxy mode"), "{:?}", r.warnings);
        let db = h.file(KEYFILE).unwrap();
        assert!(db.contains("picture-uri='file:///bg.png'") && !db.contains("picture-options") && !db.contains("screensaver") && !db.contains("proxy"), "{db}");
        assert!(gv_string("a\nb").is_none() && gv_strings(&["a".into(), "b\r".into()]).is_none());
    }

    /// A user database `dconf compile` refuses fails that user's refresh only:
    /// the key files are put back, the compiled database stays.
    #[test]
    fn a_database_that_does_not_compile_is_rolled_back() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.put("/etc/dconf/db/local", "compiled");
        h.enable("UserGnomeSettings", &[("Settings", Val::Pairs(&[("org/gnome/a/b", "'ok'")]))]);
        let u = jdoe();
        assert_eq!(h.run_with(&GnomeUser, None, Some(&u)).status, CseStatus::Ok);
        h.put(COMPILED, "compiled");
        let good = h.file(KEYFILE).unwrap();
        // Brackets and quotes match, but dconf cannot parse it.
        h.enable("UserGnomeSettings", &[("Settings", Val::Pairs(&[("org/gnome/a/b", "true false")]))]);
        h.fake.respond(COMPILE, 1, "");
        let r = h.run_with(&GnomeUser, None, Some(&u));
        assert_eq!(r.status, CseStatus::Error);
        assert_eq!(h.file(KEYFILE).unwrap(), good);
        assert_eq!(h.file(COMPILED).unwrap(), "compiled");
        assert!(!h.fake.ran("dconf update"), "no shared update to break");
    }

    /// A uid that belonged to another name (a renamed account, a reused uid):
    /// the new name takes the uid's files over instead of failing.
    #[test]
    fn a_uid_held_by_another_name_is_taken_over() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.put("/etc/dconf/db/local", "compiled");
        h.enable("UserGnomeScreenLock", &[]);
        let alice = UserInfo { name: "alice".into(), uid: 1500, gid: 1500, home: "/home/alice".into() };
        let bob = UserInfo { name: "bob".into(), ..alice.clone() };
        assert_eq!(h.run_owned(&GnomeUser, Some(&alice), "gnome-user:alice").status, CseStatus::Ok);
        h.put(COMPILED, "compiled");
        let r = h.run_owned(&GnomeUser, Some(&bob), "gnome-user:bob");
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.file(KEYFILE).unwrap().contains("user bob"));
        assert!(h.state.files.values().all(|m| m.owner == "gnome-user:bob"), "{:?}", h.state.files);
        assert!(h.state.users_of(USER_CSE).iter().eq(["bob"]));
        // bob without user policy: the files alice left go.
        h.clear();
        h.run_owned(&GnomeUser, Some(&bob), "gnome-user:bob");
        assert!(h.file(KEYFILE).is_none() && h.file(COMPILED).is_none() && h.state.files.is_empty());
    }

    #[test]
    fn no_dconf_root_and_leave() {
        let mut h = Harness::new();
        user_policies(&mut h);
        let u = jdoe();
        assert_eq!(h.run_with(&GnomeUser, None, Some(&u)).status, CseStatus::NotApplicable);
        assert!(h.file(KEYFILE).is_none() && h.file(RUNTIME).is_none());
        install(&h.sys, "dconf");
        let root = UserInfo { name: "root".into(), uid: 0, gid: 0, home: "/root".into() };
        assert_eq!(h.run_with(&GnomeUser, None, Some(&root)).status, CseStatus::NotApplicable);
        assert!(h.state.files.is_empty());
        h.run_with(&GnomeUser, None, Some(&u));
        assert!(h.file(KEYFILE).is_some());
        // lgp leave, with the user no longer resolvable (uid 0): the state names the files.
        h.clear();
        h.target = crate::cse::Target { leaving: true, ..Default::default() };
        let gone = UserInfo { name: "jdoe".into(), uid: 0, gid: 0, home: String::new() };
        h.run_with(&GnomeUser, None, Some(&gone));
        assert!(h.file(KEYFILE).is_none() && h.file(RUNTIME).is_none() && h.state.files.is_empty());
    }

    #[test]
    fn values() {
        assert_eq!(gv_string("it's a \\ test").unwrap(), "'it\\'s a \\\\ test'");
        assert_eq!(picture_uri("/a b/ü.png").unwrap(), "file:///a%20b/%C3%BC.png");
        assert_eq!(picture_uri("file:///x.png").unwrap(), "file:///x.png");
        assert!(picture_uri("C:\\x.png").is_none() && picture_uri("file://host/x").is_none() && picture_uri("/a\nb").is_none());
        assert_eq!(host_port("proxy:3128"), Some(("proxy".into(), 3128)));
        assert_eq!(host_port("https://p.example.com:443/"), Some(("p.example.com".into(), 443)));
        assert_eq!(host_port("proxy"), None);
        assert_eq!(host_port("proxy:0"), None);
        assert_eq!(host_port("a b:80"), None);
        assert_eq!(db_of("/etc/lgp/dconf/lgp-user-15.d/locks/90-lgp"), Some("lgp-user-15"));
        assert_eq!(db_of("/run/dconf/user/15"), None);
        assert_eq!(db_of("/etc/dconf/db/local.d/90-lgp"), None);
        assert!(is_user_owner("gnome-user") && is_user_owner("gnome-user:jdoe") && !is_user_owner("gnome-users") && !is_user_owner("gnome"));
        for ok in ["uint32 5", "@as []", "<'x'>", "('a', 1)", "\"dq\"", "'a\\'b'", "['a]', 'b']", "{'k': <1>}"] {
            assert!(plausible_gvariant(ok), "{ok}");
        }
        for bad in ["", " ", "'abc", "['a', 'b'", "'a'\n", "(1]", "'a\\'", "1)"] {
            assert!(!plausible_gvariant(bad), "{bad:?}");
        }
    }

    /// An empty list is written with its type (`dconf compile` refuses a bare
    /// `[]`); an empty bypass box is GNOME's default list.
    #[test]
    fn empty_lists() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.put("/etc/dconf/db/local", "compiled");
        h.enable("UserGnomeFavoriteApps", &[("Apps", Val::List(&[]))]);
        h.enable("UserGnomeProxy", &[("HttpProxy", Val::Str("proxy:3128")), ("IgnoreHosts", Val::Str(""))]);
        h.enable("UserGnomeSettings", &[("Settings", Val::Pairs(&[("org/gnome/a/b", "[ ]"), ("org/gnome/a/c", "@as []")]))]);
        let r = h.run_with(&GnomeUser, None, Some(&jdoe()));
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("org/gnome/a/b") && r.warnings[0].contains("@as []"), "{:?}", r.warnings);
        let db = h.file(KEYFILE).unwrap();
        assert!(db.contains("favorite-apps=@as []\n"), "{db}");
        assert!(db.contains("ignore-hosts=['localhost', '127.0.0.0/8', '::1']\n"), "{db}");
        assert!(db.contains("[org/gnome/a]\nc=@as []\n"), "{db}");
        // Only commas and spaces: no empty entries, the default.
        h.enable("UserGnomeProxy", &[("HttpProxy", Val::Str("proxy:3128")), ("IgnoreHosts", Val::Str(" , ,  "))]);
        h.run_with(&GnomeUser, None, Some(&jdoe()));
        assert!(h.file(KEYFILE).unwrap().contains("ignore-hosts=['localhost', '127.0.0.0/8', '::1']\n"));
        h.enable("UserGnomeProxy", &[("HttpProxy", Val::Str("proxy:3128")), ("IgnoreHosts", Val::Str(",corp.local,, "))]);
        h.run_with(&GnomeUser, None, Some(&jdoe()));
        assert!(h.file(KEYFILE).unwrap().contains("ignore-hosts=['corp.local']\n"));
        assert_eq!(gv_strings(&[]).unwrap(), "@as []");
        assert!(!plausible_gvariant("{}") && plausible_gvariant("@a{sv} {}"));
    }

    /// The `local` database and the folders lgp made go with the last GNOME
    /// policy (here at a revert, as at `lgp leave`), unless the admin used them.
    #[test]
    fn what_lgp_made_goes_with_the_last_policy() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        let compiled = h.sys.path("/etc/dconf/db/local");
        h.fake.on_run("dconf compile /etc/dconf/db/local ", move || std::fs::write(&compiled, b"GVariant").unwrap());
        h.enable("UserGnomeScreenLock", &[]);
        h.enable("GnomeSettings", &[("Settings", Val::Pairs(&[("org/gnome/desktop/interface/clock-format", "'24h'")]))]);
        assert_eq!(h.run(&Gnome).status, CseStatus::Ok);
        assert_eq!(h.run_with(&GnomeUser, None, Some(&jdoe())).status, CseStatus::Ok);
        assert!(h.file(PROFILE).is_some() && h.file("/etc/dconf/db/local").is_some());
        // The computer's policy goes first: the user's database still needs local.
        h.clear();
        h.run(&Gnome);
        assert!(h.file("/etc/dconf/db/local").is_some() && h.state.cse.contains_key("gnome"));
        h.run_with(&GnomeUser, None, Some(&jdoe()));
        assert!(!h.sys.path("/etc/dconf").exists(), "lgp's dconf folders survived");
        assert!(!h.state.cse.contains_key("gnome") && h.state.files.is_empty());

        // The admin puts a key file of their own into local.d: local is theirs now.
        h.enable("UserGnomeScreenLock", &[]);
        h.run_with(&GnomeUser, None, Some(&jdoe()));
        h.put("/etc/dconf/db/local.d/00-site", "[org/x]\nk=1\n");
        h.clear();
        let r = h.run_with(&GnomeUser, None, Some(&jdoe()));
        assert!(h.file("/etc/dconf/db/local").is_some() && h.file("/etc/dconf/db/local.d/00-site").is_some(), "{:?}", r.changes);
        assert!(!h.state.cse.contains_key("gnome"), "forgotten all the same");
    }

    #[test]
    fn reads_key_files_back() {
        let mut db = Db::default();
        db.read_keyfile("# c\n[org/a/]\nk = 'v=1'\n\n[org/b]\n# x=1\nn=2\nstray\n");
        db.read_locks("# c\n/org/a/k\n\nnot-a-path\n");
        assert_eq!(db.paths().into_iter().collect::<Vec<_>>(), ["/org/a/k", "/org/b/n"]);
        assert_eq!(db.keys["org/a"]["k"], "'v=1'");
        let mut w = Vec::new();
        db.without(&["/org/a/k".to_owned()].into(), &mut w);
        assert!(db.locks.is_empty() && w.len() == 1 && db.keyfile("t").contains("[org/b]\nn=2\n"));
    }

    /// iface-state-version: a record of what lgp created that does not read stops
    /// the computer's and the user's extension before any change.
    #[test]
    fn state_version_an_unreadable_record_changes_nothing() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.enable("GnomeScreenLock", &[("IdleDelaySeconds", Val::Num(600))]);
        let newer = serde_json::json!({"dirs": "a newer shape"});
        h.state.cse.insert(CREATED_KEY.into(), newer.clone());
        let r = h.run(&Gnome);
        assert_eq!(r.status, CseStatus::Error, "{r:?}");
        assert!(h.file(DB_FILE).is_none() && h.file(PROFILE).is_none());
        assert!(h.fake.commands().is_empty(), "{:?}", h.fake.commands());
        let user = crate::cse::UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let r = h.run_with(&GnomeUser, None, Some(&user));
        assert_eq!(r.status, CseStatus::Error, "{r:?}");
        assert!(h.state.files.is_empty(), "{:?}", h.state.files);
        assert_eq!(h.state.cse[CREATED_KEY], newer);
    }
}
