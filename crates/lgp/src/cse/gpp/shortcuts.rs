//! Shortcuts preferences (Preferences > Windows Settings > Shortcuts):
//! `<Machine|User>/Preferences/Shortcuts/Shortcuts.xml`. CSE
//! `{C418DD9D-0D14-4EFB-8FBF-CFE535C8FAC7}`, GPMC tool extension
//! `{CEFFA6E2-E3BD-421B-852C-6F6A79A59BC1}`.
//!
//! A shortcut becomes a freedesktop `.desktop` launcher at `shortcutPath`
//! (variables expanded, see [`super::vars`]; `.desktop` is added when missing):
//! `%DesktopDir%` is the user's desktop (User Configuration only),
//! `%StartMenuDir%`/`%ProgramsDir%` the application menu
//! (`~/.local/share/applications`, or `/usr/local/share/applications` for the
//! computer), `%StartUpDir%` XDG autostart. An absolute Linux path is used as is.
//!
//! * **File system object** (`targetType="FILESYSTEM"`): `Type=Application`,
//!   `Exec=` the target (an absolute Linux path) and its arguments, `Path=` the
//!   "Start in" folder.
//! * **URL** (`targetType="URL"`): `Type=Link`, `URL=`.
//! * **Shell object** (`targetType="SHELL"`): no Linux counterpart; skipped
//!   with a warning.
//!
//! `Name=` is the shortcut's file name, `Comment=` its comment, `Icon=` an
//! absolute Linux path or an icon name (a Windows icon path is left out with a
//! warning). Every value is checked (no line breaks or other control
//! characters) and escaped as the Desktop Entry Specification says; `Exec=`
//! arguments are quoted. Window style and shortcut key have no counterpart.
//! Launchers in an `applications` or `autostart` folder are 0644, elsewhere
//! (desktop) 0755, which desktops require to start them.
//!
//! Create writes a missing launcher, Update and Replace write it, Delete
//! deletes it. Removing the item ("Remove this item when it is no longer
//! applied") deletes a launcher it created or restores the file it replaced.
//! The path rules of [`super::fsops`] apply; in User Configuration every
//! operation runs as the user.

use super::files::{forget, put_file, revert_files, FileRecord, HeldBackups};
use super::fsops::{refused, skip_refusals, Fs, Kind};
use super::vars::ScopeVars;
use super::{process, Handler, PrefItem};
use crate::cse::{header, Cse, CseCtx, Outcome};
use anyhow::Result;
use lgp_core::gpo::Scope;
use lgp_core::gpp::{Action, Item};

pub const FILE: &str = "Shortcuts/Shortcuts.xml";

/// A Desktop Entry string value: no control characters; `\` escaped, a
/// leading space as `\s`.
pub fn desktop_string(v: &str) -> Result<String, String> {
    if v.chars().any(char::is_control) {
        return Err(format!("{v:?} contains a line break or another control character"));
    }
    let mut o = String::with_capacity(v.len());
    for (i, c) in v.chars().enumerate() {
        match c {
            '\\' => o.push_str("\\\\"),
            ' ' if i == 0 => o.push_str("\\s"),
            c => o.push(c),
        }
    }
    Ok(o)
}

/// One `Exec=` argument, quoted when it has a reserved character, `%` doubled
/// (before the string escaping of [`desktop_string`]).
pub fn exec_arg(a: &str) -> String {
    const RESERVED: &str = " \t\n\"'\\><~|&;$*?#()`=";
    let quoted = if a.is_empty() || a.contains(|c| RESERVED.contains(c)) {
        let mut q = String::from("\"");
        for c in a.chars() {
            if "\"`$\\".contains(c) {
                q.push('\\');
            }
            q.push(c);
        }
        q.push('"');
        q
    } else {
        a.to_owned()
    };
    quoted.replace('%', "%%")
}

/// Splits GPMC's argument string: whitespace separates, double quotes group.
pub fn split_args(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted, mut any) = (Vec::new(), String::new(), false, false);
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

fn valid_url(u: &str) -> bool {
    let Some((scheme, rest)) = u.split_once(':') else { return false };
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
        && !rest.is_empty()
        && !u.chars().any(|c| c.is_whitespace() || c.is_control())
}

struct ShortcutsHandler {
    vars: ScopeVars,
    held: HeldBackups,
}

impl ShortcutsHandler {
    fn path(&self, item: &Item) -> Result<String, String> {
        let mut p = self.vars.path(item.prop("shortcutPath")).map_err(|why| format!("shortcutPath: {why}; skipped"))?;
        if p == "/" {
            return Err("shortcutPath is /; skipped".into());
        }
        if !p.ends_with(".desktop") {
            p.push_str(".desktop");
        }
        Ok(p)
    }

    /// The launcher's content, or why the item is skipped.
    fn entry(&self, ctx: &mut CseCtx, pi: &PrefItem, path: &str) -> Result<String, String> {
        let item = &pi.item;
        let s = |v: &str, what: &str| desktop_string(v).map_err(|e| format!("{what}: {e}; skipped"));
        let file = path.rsplit('/').next().unwrap_or(path);
        let name = file.strip_suffix(".desktop").unwrap_or(file);
        if name.is_empty() {
            return Err("the shortcut has no name; skipped".into());
        }
        let mut lines = vec!["[Desktop Entry]".to_owned()];
        let target_type = item.prop("targetType").trim().to_ascii_uppercase();
        match target_type.as_str() {
            "SHELL" => return Err("a shell object (Control Panel, Computer, ...) has no Linux counterpart; skipped".into()),
            "URL" => {
                let url = self.vars.expand(item.prop("targetPath").trim(), &|_| None).map_err(|e| format!("targetPath: {e}; skipped"))?.text;
                if !valid_url(&url) {
                    return Err(format!("targetPath {url:?} is not a URL; skipped"));
                }
                lines.push("Type=Link".into());
                lines.push(format!("Name={}", s(name, "name")?));
                lines.push(format!("URL={}", s(&url, "targetPath")?));
            }
            "FILESYSTEM" | "" => {
                let target = self.vars.path(item.prop("targetPath")).map_err(|why| format!("targetPath: {why}; skipped"))?;
                let mut exec = vec![exec_arg(&target)];
                let args = self.vars.expand(item.prop("arguments"), &|_| None).map_err(|e| format!("arguments: {e}; skipped"))?.text;
                exec.extend(split_args(&args).iter().map(|a| exec_arg(a)));
                lines.push("Type=Application".into());
                lines.push(format!("Name={}", s(name, "name")?));
                lines.push(format!("Exec={}", s(&exec.join(" "), "arguments")?));
                if !item.prop("startIn").trim().is_empty() {
                    let dir = self.vars.path(item.prop("startIn")).map_err(|why| format!("startIn: {why}; skipped"))?;
                    lines.push(format!("Path={}", s(&dir, "startIn")?));
                }
            }
            other => return Err(format!("targetType {other:?} is not one lgp knows; skipped")),
        }
        let comment = item.prop("comment").trim();
        if !comment.is_empty() {
            lines.push(format!("Comment={}", s(comment, "comment")?));
        }
        let icon = item.prop("iconPath").trim();
        if !icon.is_empty() {
            if icon.contains(['/', '\\', '%']) {
                match self.vars.path(icon) {
                    Ok(p) => lines.push(format!("Icon={}", s(&p, "iconPath")?)),
                    Err(why) => ctx.warnings.push(format!("shortcut {name}: iconPath {why}; the default icon is used")),
                }
            } else if icon.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                lines.push(format!("Icon={icon}"));
            } else {
                ctx.warnings.push(format!("shortcut {name}: iconPath {icon:?} is not an icon name; the default icon is used"));
            }
        }
        Ok(format!("{}{}\n", header("#", &format!("shortcut {:?} from GPO {}", item.name, pi.gpo_name)), lines.join("\n")))
    }
}

impl Handler for ShortcutsHandler {
    type Record = FileRecord;

    fn kind(&self, _item: &Item) -> String {
        "Shortcut".into()
    }

    fn same_target(&self, _ctx: &CseCtx, pi: &PrefItem, record: &FileRecord) -> bool {
        record.target.is_empty() || self.path(&pi.item).is_ok_and(|p| p == record.target)
    }

    fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut FileRecord) -> Result<Option<String>> {
        let item = &pi.item;
        if !item.remove_policy {
            forget(ctx, record);
        }
        let path = match self.path(item) {
            Ok(p) => p,
            Err(why) => return Ok(Some(why)),
        };
        record.target = path.clone();
        let fs = self.vars.fs(ctx.sys);
        skip_refusals(self.apply_with(ctx, &fs, pi, &path, record))
    }

    fn revert(&mut self, ctx: &mut CseCtx, _key: &str, record: &FileRecord) -> Result<Option<String>> {
        let fs = self.vars.fs(ctx.sys);
        skip_refusals(revert_files(ctx, &fs, record))
    }
}

impl ShortcutsHandler {
    fn apply_with(&mut self, ctx: &mut CseCtx, fs: &Fs, pi: &PrefItem, path: &str, record: &mut FileRecord) -> Result<Option<String>> {
        let item = &pi.item;
        if item.action == Action::Delete {
            let p = fs.resolve_parent(path)?;
            if let Some(why) = refused(&p, true) {
                return Ok(Some(why));
            }
            return match fs.meta(&p)? {
                Some(m) if m.kind == Kind::Dir => Ok(Some(format!("{p} is a folder; it is left as it is"))),
                Some(_) => {
                    fs.unlink(&p)?;
                    ctx.changes.push(format!("deleted {p}"));
                    Ok(None)
                }
                None => Ok(None),
            };
        }
        let content = match self.entry(ctx, pi, path) {
            Ok(c) => c,
            Err(why) => return Ok(Some(why)),
        };
        let resolved = fs.resolve(path)?;
        if item.action == Action::Create && refused(&resolved, false).is_none() && fs.meta(&resolved)?.is_some() {
            return Ok(None);
        }
        let parent = resolved.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        let mode = if parent.ends_with("/applications") || parent.ends_with("/autostart") { 0o644 } else { 0o755 };
        put_file(ctx, fs, &resolved, Some(content.as_bytes()), false, mode, record, item.remove_policy, &mut self.held)
    }
}

/// Computer Configuration > Preferences > Windows Settings > Shortcuts.
pub struct Shortcuts;

impl Cse for Shortcuts {
    fn id(&self) -> &'static str {
        "gpp-shortcuts"
    }
    fn name(&self) -> &'static str {
        "Shortcuts"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let mut h = ShortcutsHandler { vars: ScopeVars::new(ctx, Scope::Machine), held: HeldBackups::default() };
        process(ctx, Scope::Machine, FILE, &mut h)
    }
}

/// User Configuration > Preferences > Windows Settings > Shortcuts: as the user.
pub struct ShortcutsUser;

impl Cse for ShortcutsUser {
    fn id(&self) -> &'static str {
        "gpp-shortcuts-user"
    }
    fn name(&self) -> &'static str {
        "Shortcuts (user)"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        if ctx.user.is_none() {
            return Ok(Outcome::NotApplicable("no user".into()));
        }
        let mut h = ShortcutsHandler { vars: ScopeVars::new(ctx, Scope::User), held: HeldBackups::default() };
        process(ctx, Scope::User, FILE, &mut h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::gpp::vars::testing::{gpo, jdoe};
    use crate::cse::gpp::ItemOutcome;
    use crate::cse::testing::Harness;
    use crate::cse::CseStatus;
    use std::os::unix::fs::PermissionsExt;

    #[allow(clippy::too_many_arguments)]
    fn shortcut(uid: &str, name: &str, path: &str, kind: &str, target: &str, args: &str, action: &str, extra: &str) -> String {
        format!(
            r#"<Shortcut clsid="{{4F2F7C55-2790-433e-8127-0739D1CFA327}}" name="{name}" status="{name}" image="2" changed="2026-12-01 10:00:00" uid="{{{uid}}}" {extra}><Properties pidl="" targetType="{kind}" action="{action}" comment="Company &amp; intranet" shortcutKey="0" startIn="" arguments="{args}" iconIndex="0" targetPath="{target}" iconPath="" window="" shortcutPath="{path}"/></Shortcut>"#
        )
    }

    fn shortcuts_xml(items: &[String]) -> String {
        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Shortcuts clsid=\"{{872ECB34-B2EC-401b-A585-D32574AA90EE}}\">{}</Shortcuts>", items.concat())
    }

    const RP: &str = r#"removePolicy="1""#;

    fn body(h: &Harness, p: &str) -> Vec<String> {
        h.file(p).unwrap().lines().filter(|l| !l.starts_with('#')).map(str::to_owned).collect()
    }

    #[test]
    fn computer_launchers_in_the_menu() {
        let mut h = Harness::new();
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &shortcuts_xml(&[
                shortcut("1", "Intranet", "%StartMenuDir%\\Intranet", "URL", "https://intranet.corp.example.com/?q=%ComputerName%", "", "U", RP),
                shortcut("2", "Editor", "%ProgramsDir%\\Editor", "FILESYSTEM", "/usr/bin/gedit", "--new-window &quot;My File.txt&quot; 100%", "U", RP),
                shortcut("3", "Desk", "%DesktopDir%\\Desk", "URL", "https://x", "", "U", ""),
                shortcut("4", "Panel", "%StartMenuDir%\\Panel", "SHELL", "::{21EC2020-3AEA-1069-A2DD-08002B30309D}", "", "U", ""),
            ]),
        );
        let r = h.run(&Shortcuts);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        let o: Vec<_> = r.items.iter().map(|i| i.outcome).collect();
        assert_eq!(o, vec![ItemOutcome::Applied, ItemOutcome::Applied, ItemOutcome::Skipped, ItemOutcome::Skipped]);
        assert!(r.items[2].detail.as_deref().unwrap().contains("%DesktopDir%"));
        assert!(r.items[3].detail.as_deref().unwrap().contains("shell object"));
        assert_eq!(
            body(&h, "/usr/local/share/applications/Intranet.desktop"),
            ["[Desktop Entry]", "Type=Link", "Name=Intranet", "URL=https://intranet.corp.example.com/?q=LINUX01", "Comment=Company & intranet"]
        );
        assert_eq!(
            body(&h, "/usr/local/share/applications/Editor.desktop"),
            ["[Desktop Entry]", "Type=Application", "Name=Editor", "Exec=/usr/bin/gedit --new-window \"My File.txt\" 100%%", "Comment=Company & intranet"]
        );
        let m = std::fs::metadata(h.sys.path("/usr/local/share/applications/Editor.desktop")).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o644);

        h.gpo_dirs.clear();
        h.run(&Shortcuts);
        assert!(h.file("/usr/local/share/applications/Editor.desktop").is_none());
        assert!(!h.sys.path("/usr/local/share/applications").exists());
    }

    #[test]
    fn user_desktop_launchers() {
        let mut h = Harness::new();
        let u = jdoe();
        gpo(
            &mut h,
            "G",
            "User",
            FILE,
            &shortcuts_xml(&[
                shortcut("1", "Tool", "%DesktopDir%\\Tool", "FILESYSTEM", "%UserProfile%\\bin\\tool", "", "U", RP),
                shortcut("2", "Mail", "/home/jdoe/.local/share/applications/mail.desktop", "URL", "mailto:help@corp.example.com", "", "C", ""),
            ]),
        );
        let r = h.run_with(&ShortcutsUser, None, Some(&u));
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(body(&h, "/home/jdoe/Desktop/Tool.desktop")[3], "Exec=/home/jdoe/bin/tool");
        assert_eq!(std::fs::metadata(h.sys.path("/home/jdoe/Desktop/Tool.desktop")).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(body(&h, "/home/jdoe/.local/share/applications/mail.desktop")[2], "Name=mail");
        // Create leaves an existing launcher as it is.
        h.put("/home/jdoe/.local/share/applications/mail.desktop", "edited");
        h.run_with(&ShortcutsUser, None, Some(&u));
        assert_eq!(h.file("/home/jdoe/.local/share/applications/mail.desktop").as_deref(), Some("edited"));
    }

    #[test]
    fn replace_restores_and_delete_removes() {
        let mut h = Harness::new();
        h.put("/usr/local/share/applications/app.desktop", "[Desktop Entry]\nName=Local\n");
        h.put("/usr/local/share/applications/old.desktop", "x");
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &shortcuts_xml(&[
                shortcut("1", "app", "/usr/local/share/applications/app", "FILESYSTEM", "/opt/app/run", "", "R", RP),
                shortcut("2", "old", "%StartMenuDir%\\old", "FILESYSTEM", "", "", "D", ""),
                shortcut("3", "evil", "/etc/sudoers.d/evil", "FILESYSTEM", "/bin/sh", "", "R", ""),
                shortcut("4", "win", "%StartMenuDir%\\win", "FILESYSTEM", "C:\\Windows\\notepad.exe", "", "R", ""),
            ]),
        );
        let r = h.run(&Shortcuts);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert!(h.file("/usr/local/share/applications/app.desktop").unwrap().contains("Exec=/opt/app/run\n"));
        assert!(h.file("/usr/local/share/applications/old.desktop").is_none());
        assert_eq!(r.items[2].outcome, ItemOutcome::Skipped);
        assert!(!h.sys.path("/etc/sudoers.d").exists());
        assert!(r.items[3].detail.as_deref().unwrap().contains("not an absolute Linux path"));
        h.gpo_dirs.clear();
        h.run(&Shortcuts);
        assert_eq!(h.file("/usr/local/share/applications/app.desktop").as_deref(), Some("[Desktop Entry]\nName=Local\n"));
    }

    /// The admin replaced the folder lgp made for a launcher with their own,
    /// holding the same launcher: a refresh finds it unchanged and writes
    /// nothing, and removing the item keeps it, with the warning.
    #[test]
    fn a_folder_swapped_in_with_the_same_launcher_keeps_it() {
        let mut h = Harness::new();
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &shortcuts_xml(&[shortcut("1", "app", "/srv/new/sub/app", "FILESYSTEM", "/opt/app/run", "", "U", RP)]));
        let r = h.run(&Shortcuts);
        assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{:?} {:?}", r.detail, r.items);
        let launcher = "/srv/new/sub/app.desktop";
        let content = h.file(launcher).unwrap();
        // Renamed, not deleted: their folder must not reuse the freed inode, or it would look like lgp's.
        std::fs::rename(h.sys.path("/srv/new/sub"), h.sys.path("/gone")).unwrap();
        h.put(launcher, &content);
        let r = h.run(&Shortcuts);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert!(r.changes.is_empty(), "nothing written: {:?}", r.changes);

        h.gpo_dirs.clear();
        let r = h.run(&Shortcuts);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("gone or was replaced"), "{:?}", r.warnings);
        assert!(r.changes.is_empty(), "{:?}", r.changes);
        assert_eq!(h.file(launcher), Some(content));
    }

    #[test]
    fn gpmc_fixture() {
        let mut h = Harness::new();
        let xml = include_str!("../../../../lgp-core/tests/fixtures/gpp/Shortcuts.xml");
        gpo(&mut h, "Linux Base", "Machine", FILE, xml);
        let r = h.run(&Shortcuts);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        let o: Vec<_> = r.items.iter().map(|i| i.outcome).collect();
        assert_eq!(o, vec![ItemOutcome::Applied, ItemOutcome::Applied, ItemOutcome::Skipped]);
        assert_eq!(
            body(&h, "/usr/local/share/applications/Acme Tool.desktop"),
            [
                "[Desktop Entry]",
                "Type=Application",
                "Name=Acme Tool",
                "Exec=/opt/acme/bin/acme --profile \"Default Profile\"",
                "Path=/var/lib/Acme",
                "Icon=/opt/acme/share/acme.png"
            ]
        );
        assert!(h
            .file("/usr/local/share/applications/Intranet.desktop")
            .unwrap()
            .contains("\nType=Link\nName=Intranet\nURL=https://intranet.corp.example.com/\nComment=Company intranet\n"));
    }

    #[test]
    fn values_are_validated_and_escaped() {
        assert_eq!(desktop_string("a\\b").unwrap(), "a\\\\b");
        assert_eq!(desktop_string(" lead").unwrap(), "\\slead");
        assert!(desktop_string("a\nExec=evil").is_err());
        assert!(desktop_string("a\rb").is_err());
        assert_eq!(exec_arg("plain"), "plain");
        assert_eq!(exec_arg("a b"), "\"a b\"");
        assert_eq!(exec_arg("$HOME`x`\"q\"\\"), "\"\\$HOME\\`x\\`\\\"q\\\"\\\\\"");
        assert_eq!(exec_arg("50%"), "50%%");
        assert_eq!(exec_arg(""), "\"\"");
        assert_eq!(split_args(r#"-a "b c"  d"#), vec!["-a", "b c", "d"]);
        assert_eq!(split_args(r#""" x"#), vec!["", "x"]);
        // A backslash in a quoted argument: four in the file, as the specification says.
        assert_eq!(desktop_string(&exec_arg("a\\b c")).unwrap(), "\"a\\\\\\\\b c\"");
        assert!(valid_url("https://x/y?z=1") && valid_url("mailto:a@b") && !valid_url("no scheme") && !valid_url("1x:y") && !valid_url("http://a b"));

        // A line break smuggled into a value skips the item.
        let mut h = Harness::new();
        let bad = shortcut("1", "Bad", "/srv/Bad", "URL", "https://x", "", "U", "").replace("Company &amp; intranet", "x&#10;Exec=/bin/evil");
        gpo(&mut h, "G", "Machine", FILE, &shortcuts_xml(&[bad]));
        let r = h.run(&Shortcuts);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped);
        assert!(r.items[0].detail.as_deref().unwrap().contains("comment"), "{:?}", r.items[0]);
        assert!(h.file("/srv/Bad.desktop").is_none());
    }
}
