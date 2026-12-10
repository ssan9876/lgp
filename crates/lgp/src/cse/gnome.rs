//! Desktop (GNOME) policies -> dconf databases with locks.
//!
//! **Computer Configuration** writes the `local` system database
//! (`/etc/dconf/db/local.d/90-lgp`), which the default profile
//! (`/etc/dconf/profile/user`) lists: every user gets it.
//!
//! **User Configuration** ([`GnomeUser`]) writes a database per user,
//! `/etc/dconf/db/lgp-user-<uid>.d/90-lgp` (and `locks/90-lgp`), compiled by
//! `dconf update` into `/etc/dconf/db/lgp-user-<uid>`. The user reads it through
//! a **runtime profile**, `/run/dconf/user/<uid>`, which dconf opens before
//! `/etc/dconf/profile/user` when `DCONF_PROFILE` is not set (dconf 0.19 and
//! later; Ubuntu 24.04 and Rocky 9 ship 0.40). lgp writes it at every user
//! refresh (logon, background refresh; `/run` is emptied at boot) as a copy of
//! the profile the user would get without it, with `system-db:lgp-user-<uid>`
//! added right after `system-db:local` (or after the `user-db` line):
//!
//! ```text
//! user-db:user                 the user's own changes
//! system-db:local              Computer Configuration (and the admin's local.d)
//! system-db:lgp-user-<uid>     User Configuration
//! system-db:site, ...          what the distribution's profile lists after local
//! ```
//!
//! dconf takes a key's value from the first database that has it, so the user's
//! own change wins over policy unless a database below locks the key: a key is
//! locked only when the policy says so. The computer's database comes before
//! the user's, so for a key both set the computer's value wins, as on Windows;
//! since a lock in the user's database would still override `local`, a user key
//! the computer's database sets is left out, with a warning naming it. Users
//! without user policy get no runtime profile and no database: nothing changes
//! for them.

use super::{header, Cse, CseCtx, Outcome, UserInfo};
use crate::state::DesiredFile;
use crate::sys::{Cmd, Sys};
use anyhow::Result;
use lgp_core::defs::Settings;
use lgp_core::gpo::Scope;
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
/// Where dconf looks for the default profile, in order (`/etc`, then `XDG_DATA_DIRS`).
const DEFAULT_PROFILES: &[&str] = &[PROFILE, "/usr/local/share/dconf/profile/user", "/usr/share/dconf/profile/user"];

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
                Some((section, key)) if valid_path(section, key) && !value.chars().any(char::is_control) => self.set(section, key, value, lock),
                _ => warnings.push(format!("ignored invalid dconf key {path:?} (expected path/key)")),
            }
        }
    }

    /// Drops the keys `other` sets (the computer's), naming each in a warning.
    fn without(&mut self, other: &BTreeSet<String>, warnings: &mut Vec<String>) {
        for (section, keys) in self.keys.iter_mut() {
            keys.retain(|k, _| {
                let path = format!("/{section}/{k}");
                if other.contains(&path) {
                    warnings.push(format!("{path} is also set by Computer Configuration: the computer's value is used"));
                    self.locks.remove(&path);
                    false
                } else {
                    true
                }
            });
        }
        self.keys.retain(|_, keys| !keys.is_empty());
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
        if ctx.sync_files(&desired)? && ctx.sys.have("dconf") {
            ctx.sys.exec_ok(Cmd::new("dconf").arg("update"))?;
        }
        Ok(Outcome::Applied)
    }
}

/// The user's database, as profiles name it: `lgp-user-<uid>`.
pub fn user_db(uid: u32) -> String {
    format!("lgp-user-{uid}")
}

fn user_keyfile(db: &str) -> String {
    format!("{DB_DIR}/{db}.d/90-lgp")
}

fn user_locks(db: &str) -> String {
    format!("{DB_DIR}/{db}.d/locks/90-lgp")
}

pub fn runtime_profile(uid: u32) -> String {
    format!("{RUNTIME_PROFILE_DIR}/{uid}")
}

/// The database a managed key file or lock file belongs to (`lgp-user-<uid>`).
fn db_of(path: &str) -> Option<&str> {
    let name = path.strip_prefix(DB_DIR)?.strip_prefix('/')?.split_once(".d/")?.0;
    (name.starts_with("lgp-user-") && !name.contains('/')).then_some(name)
}

/// A GVariant string literal: single quotes, with `'` and `\` escaped.
pub fn gv_string(s: &str) -> String {
    let mut o = String::from("'");
    for c in s.chars() {
        if c == '\'' || c == '\\' {
            o.push('\\');
        }
        o.push(c);
    }
    o.push('\'');
    o
}

fn gv_strings(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| gv_string(s)).collect::<Vec<_>>().join(", "))
}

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
        match picture_uri(picture.trim()) {
            Some(uri) => {
                let lock = p.bool("Lock");
                db.set(BG, "picture-uri", gv_string(&uri), lock);
                db.set(BG, "picture-uri-dark", gv_string(&uri), lock);
                db.set(BG, "picture-options", gv_string(&p.text("Style")), lock);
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
        db.set("org/gnome/shell", "favorite-apps", gv_strings(&apps), p.bool("Lock"));
    }
    let p = s.policy("UserGnomeProxy");
    if p.enabled() {
        let lock = p.bool("Lock");
        let mode = p.text("Mode");
        db.set(PROXY, "mode", gv_string(&mode), lock);
        match mode.as_str() {
            "manual" => {
                for (elem, section) in [("HttpProxy", "org/gnome/system/proxy/http"), ("HttpsProxy", "org/gnome/system/proxy/https")] {
                    let v = p.text(elem);
                    if v.trim().is_empty() {
                        continue;
                    }
                    match host_port(&v) {
                        Some((host, port)) => {
                            db.set(section, "host", gv_string(&host), lock);
                            db.set(section, "port", port.to_string(), lock);
                        }
                        None => warnings.push(format!("Network proxy: {v:?} is not host:port; ignored")),
                    }
                }
                let hosts: Vec<String> = p.text("IgnoreHosts").split(',').map(str::trim).filter(|h| !h.is_empty()).map(str::to_owned).collect();
                if hosts.iter().any(|h| h.chars().any(|c| c.is_control() || c.is_whitespace())) {
                    warnings.push("Network proxy: a host to bypass contains a space or a control character; the list is ignored".into());
                } else {
                    db.set(PROXY, "ignore-hosts", gv_strings(&hosts), lock);
                }
            }
            "auto" => {
                let url = p.text("AutoConfigUrl");
                let url = url.trim();
                if url.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    warnings.push(format!("Network proxy: {url:?} is not a configuration URL; ignored"));
                } else {
                    db.set(PROXY, "autoconfig-url", gv_string(url), lock);
                }
            }
            _ => {}
        }
    }
    let p = s.policy("UserGnomeSettings");
    if p.enabled() {
        db.set_pairs(p.pairs("Settings"), p.bool("Lock"), warnings);
    }
    db
}

/// `/section/key` of every key in the computer's database (`local.d`, lgp's file
/// and the admin's).
fn machine_keys(sys: &Sys) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let Ok(dir) = std::fs::read_dir(sys.path(LOCAL_DIR)) else { return keys };
    for e in dir.flatten() {
        if !e.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        let mut section = None;
        for line in text.lines().map(str::trim) {
            if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = Some(s.trim().trim_matches('/').to_owned());
            } else if let (Some(s), Some((k, _))) = (&section, line.split_once('=')) {
                if !line.starts_with('#') {
                    keys.insert(format!("/{s}/{}", k.trim()));
                }
            }
        }
    }
    keys
}

/// The profile the user gets without lgp's runtime profile, with the user's
/// database added after `system-db:local` (or after the `user-db` line).
fn user_profile(sys: &Sys, db: &str) -> String {
    let base = DEFAULT_PROFILES.iter().find_map(|p| sys.read_string_opt(p).ok().flatten()).unwrap_or_else(|| "user-db:user\n".into());
    let mut lines: Vec<String> = base.lines().map(str::to_owned).filter(|l| l.trim() != format!("system-db:{db}")).collect();
    let is = |l: &str, prefix: &str| l.trim().starts_with(prefix);
    let local = lines.iter().position(|l| l.trim() == format!("system-db:{LOCAL_DB}"));
    let at = match local {
        Some(i) => i + 1,
        None => {
            let user = lines.iter().position(|l| is(l, "user-db:"));
            // The computer's database exists but the profile skips it: list it, above the user's.
            if sys.exists(format!("{DB_DIR}/{LOCAL_DB}")) {
                let i = user.map_or(0, |i| i + 1);
                lines.insert(i, format!("system-db:{LOCAL_DB}"));
                i + 1
            } else {
                user.map_or(lines.len(), |i| i + 1)
            }
        }
    };
    lines.insert(at, format!("system-db:{db}"));
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// User Configuration > Desktop (GNOME): a dconf database for the user (see the module).
pub struct GnomeUser;

impl Cse for GnomeUser {
    fn id(&self) -> &'static str {
        "gnome-user"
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
        // uid 0: root, or (lgp leave) a user that cannot be resolved; leave still
        // removes the user's database, which the state names.
        if user.uid == 0 && !ctx.target.leaving {
            return Ok(Outcome::NotApplicable("no user GNOME settings for root".into()));
        }
        let mut db = user_settings(ctx.settings, &mut ctx.warnings);
        db.without(&machine_keys(ctx.sys), &mut ctx.warnings);
        let previous: BTreeSet<String> = ctx.state.owned_by(&ctx.owner).iter().filter_map(|p| db_of(p).map(str::to_owned)).collect();
        if db.is_empty() || ctx.target.leaving || user.uid == 0 {
            return self.sync(ctx, user, None, &previous).map(|_| Outcome::Applied);
        }
        if !ctx.sys.have("dconf") {
            self.sync(ctx, user, None, &previous)?;
            return Ok(Outcome::NotApplicable("dconf is not installed (no GNOME desktop)".into()));
        }
        self.sync(ctx, user, Some(&db), &previous)?;
        Ok(Outcome::Applied)
    }
}

impl GnomeUser {
    /// Makes the user's database, locks and runtime profile `db` (none: removes them).
    fn sync(&self, ctx: &mut CseCtx, user: &UserInfo, db: Option<&Db>, previous: &BTreeSet<String>) -> Result<()> {
        let name = user_db(user.uid);
        let mut desired = Vec::new();
        if let Some(db) = db {
            let what = format!("GNOME settings of user {} (User Configuration)", user.name.replace(char::is_control, "?"));
            desired.push(DesiredFile::new(user_keyfile(&name), db.keyfile(&what), 0o644));
            if let Some(locks) = db.locks_file(&format!("locked {what}")) {
                desired.push(DesiredFile::new(user_locks(&name), locks, 0o644));
            }
            desired.push(DesiredFile::new(runtime_profile(user.uid), user_profile(ctx.sys, &name), 0o644));
        }
        let changed = ctx.sync_files(&desired)?;
        // Databases no longer wanted: their compiled file and folders (dconf update leaves them).
        for old in previous.iter().filter(|d| db.is_none() || **d != name) {
            let compiled = format!("{DB_DIR}/{old}");
            if ctx.sys.exists(&compiled) {
                ctx.sys.remove_file(&compiled)?;
                ctx.changes.push(format!("removed {compiled}"));
            }
            if !ctx.sys.dry_run {
                let _ = std::fs::remove_dir(ctx.sys.path(format!("{DB_DIR}/{old}.d/locks")));
                let _ = std::fs::remove_dir(ctx.sys.path(format!("{DB_DIR}/{old}.d")));
            }
        }
        if db.is_some() && (changed || !ctx.sys.exists(format!("{DB_DIR}/{name}"))) {
            ctx.sys.exec_ok(Cmd::new("dconf").arg("update"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::gpp::vars::testing::jdoe;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;
    use crate::sys::testing::install;

    #[test]
    fn writes_database_locks_and_profile() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.enable("GnomeScreenLock", &[("IdleDelaySeconds", Val::Num(600))]);
        h.enable("GnomeSettings", &[("Settings", Val::Pairs(&[("org/gnome/desktop/interface/clock-format", "'24h'"), ("nokey", "1")])), ("Lock", Val::Num(0))]);
        let r = h.run(&Gnome);
        assert_eq!(r.status, CseStatus::Ok);
        assert_eq!(r.warnings.len(), 1);
        let db = h.file(DB_FILE).unwrap();
        assert!(db.contains("[org/gnome/desktop/session]\nidle-delay=uint32 600\n"));
        assert!(db.contains("[org/gnome/desktop/interface]\nclock-format='24h'\n"));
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

    const KEYFILE: &str = "/etc/dconf/db/lgp-user-1500.d/90-lgp";
    const LOCKS: &str = "/etc/dconf/db/lgp-user-1500.d/locks/90-lgp";
    const RUNTIME: &str = "/run/dconf/user/1500";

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
        // No profile on the computer: dconf's default (user-db:user) plus the user's database.
        assert_eq!(h.file(RUNTIME).unwrap(), "user-db:user\nsystem-db:lgp-user-1500\n");
        assert_eq!(h.fake.commands().iter().filter(|c| *c == "dconf update").count(), 1);

        // Unchanged: no update (the compiled database exists).
        h.put("/etc/dconf/db/lgp-user-1500", "compiled");
        h.run_with(&GnomeUser, None, Some(&u));
        assert_eq!(h.fake.commands().iter().filter(|c| *c == "dconf update").count(), 1);
        // After a reboot (/run emptied) the runtime profile comes back.
        std::fs::remove_file(h.sys.path(RUNTIME)).unwrap();
        h.run_with(&GnomeUser, None, Some(&u));
        assert!(h.file(RUNTIME).is_some());

        // Scope lost: everything goes, the compiled database too.
        h.clear();
        let r = h.run_with(&GnomeUser, None, Some(&u));
        assert_eq!(r.status, CseStatus::Ok);
        for f in [KEYFILE, LOCKS, RUNTIME, "/etc/dconf/db/lgp-user-1500"] {
            assert!(h.file(f).is_none(), "{f} survived");
        }
        assert!(!h.sys.path("/etc/dconf/db/lgp-user-1500.d").exists());
        assert!(h.state.files.is_empty());
    }

    #[test]
    fn the_computers_settings_win() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        // Computer Configuration (lgp's file) and the admin's own key file.
        h.put(DB_FILE, "# lgp\n[org/gnome/desktop/session]\nidle-delay=uint32 600\n");
        h.put("/etc/dconf/db/local.d/00-site", "[org/gnome/desktop/background/]\npicture-options='zoom'\n");
        h.put("/etc/dconf/db/local", "compiled");
        h.put(PROFILE, "user-db:user\nsystem-db:local\nsystem-db:site\nsystem-db:distro\n");
        user_policies(&mut h);
        let u = jdoe();
        let r = h.run_with(&GnomeUser, None, Some(&u));
        let named: Vec<&String> = r.warnings.iter().filter(|w| w.contains("Computer Configuration")).collect();
        assert_eq!(named.len(), 2, "{:?}", r.warnings);
        assert!(
            named[0].starts_with("/org/gnome/desktop/background/picture-options ") && named[1].starts_with("/org/gnome/desktop/session/idle-delay "),
            "{named:?}"
        );
        let db = h.file(KEYFILE).unwrap();
        assert!(!db.contains("idle-delay") && !db.contains("picture-options") && db.contains("picture-uri="), "{db}");
        assert!(!h.file(LOCKS).unwrap().contains("picture-options"));
        // Below local, above what the distribution lists after it.
        assert_eq!(h.file(RUNTIME).unwrap(), "user-db:user\nsystem-db:local\nsystem-db:lgp-user-1500\nsystem-db:site\nsystem-db:distro\n");
    }

    #[test]
    fn runtime_profile_keeps_the_default_profile() {
        let (_d, sys, _) = crate::sys::testing::sys();
        let put = |p: &str, t: &str| sys.write_file(p, t.as_bytes(), 0o644).unwrap();
        // No profile anywhere.
        assert_eq!(user_profile(&sys, "lgp-user-7"), "user-db:user\nsystem-db:lgp-user-7\n");
        // A computer database the profile does not list: listed above the user's.
        put("/etc/dconf/db/local", "x");
        assert_eq!(user_profile(&sys, "lgp-user-7"), "user-db:user\nsystem-db:local\nsystem-db:lgp-user-7\n");
        // The distribution's profile in XDG_DATA_DIRS, with comments.
        put("/usr/share/dconf/profile/user", "# distro\nuser-db:user\nsystem-db:local\nsystem-db:distro\n");
        assert_eq!(user_profile(&sys, "lgp-user-7"), "# distro\nuser-db:user\nsystem-db:local\nsystem-db:lgp-user-7\nsystem-db:distro\n");
        // /etc wins over it.
        put(PROFILE, "user-db:user\nsystem-db:local\nsystem-db:lgp-user-7\n");
        assert_eq!(user_profile(&sys, "lgp-user-7"), "user-db:user\nsystem-db:local\nsystem-db:lgp-user-7\n");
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
        assert_eq!(gv_string("it's a \\ test"), "'it\\'s a \\\\ test'");
        assert_eq!(picture_uri("/a b/ü.png").unwrap(), "file:///a%20b/%C3%BC.png");
        assert_eq!(picture_uri("file:///x.png").unwrap(), "file:///x.png");
        assert!(picture_uri("C:\\x.png").is_none() && picture_uri("file://host/x").is_none() && picture_uri("/a\nb").is_none());
        assert_eq!(host_port("proxy:3128"), Some(("proxy".into(), 3128)));
        assert_eq!(host_port("https://p.example.com:443/"), Some(("p.example.com".into(), 443)));
        assert_eq!(host_port("proxy"), None);
        assert_eq!(host_port("proxy:0"), None);
        assert_eq!(host_port("a b:80"), None);
        assert_eq!(db_of("/etc/dconf/db/lgp-user-15.d/locks/90-lgp"), Some("lgp-user-15"));
        assert_eq!(db_of("/run/dconf/user/15"), None);
        assert_eq!(db_of("/etc/dconf/db/local.d/90-lgp"), None);
    }
}
