//! Group Policy Preferences variables (`%ComputerName%`, `%UserProfile%`,
//! `%DesktopDir%`, ...) on Linux: the one place that says what each one means
//! here. Every preference type that takes a path or text expands it with
//! [`Vars`].
//!
//! | Variable | Computer Configuration | User Configuration |
//! |---|---|---|
//! | `%ComputerName%` | NetBIOS name (`LINUX01`) | same |
//! | `%DomainName%` | DNS domain (`corp.example.com`) | same |
//! | `%LogonUser%`, `%UserName%` | not mapped | the user's name |
//! | `%ProgramData%`, `%CommonAppDataDir%`, `%AllUsersProfile%` | `/var/lib` | same |
//! | `%UserProfile%`, `%HomePath%` (`%HomeDrive%` is empty) | not mapped | the user's home |
//! | `%AppDataDir%`, `%AppData%` | not mapped | `~/.config` |
//! | `%LocalAppDataDir%`, `%LocalAppData%` | not mapped | `~/.local/share` |
//! | `%DesktopDir%` | not mapped (no all-users desktop) | XDG desktop folder (`~/Desktop`) |
//! | `%MyDocumentsDir%` | not mapped | XDG documents folder (`~/Documents`) |
//! | `%StartMenuDir%`, `%ProgramsDir%` | `/usr/local/share/applications` | `~/.local/share/applications` |
//! | `%CommonStartMenuDir%`, `%CommonProgramsDir%` | `/usr/local/share/applications` | same |
//! | `%StartUpDir%` | `/etc/xdg/autostart` | `~/.config/autostart` |
//! | `%CommonStartUpDir%` | `/etc/xdg/autostart` | same |
//! | `%TempDir%`, `%Temp%`, `%Tmp%` | `/tmp` | same |
//! | `%SystemDrive%`, `%WinDir%`, `%WindowsDir%`, `%SystemRoot%`, `%SystemDir%`, `%ProgramFiles%`, `%ProgramFilesDir%`, `%CommonProgramFilesDir%`, `%CommonDesktopDir%`, `%FavoritesDir%`, ... | not mapped | not mapped |
//!
//! Names are case-insensitive. A "not mapped" variable makes the item skip
//! with a warning naming the variable. Any other `%NAME%` is an environment
//! variable: in a path it is an error (lgp does not guess), in an environment
//! variable's value it is looked up among the variables lgp sets and
//! `/etc/environment`, and left as it is (with a warning) when unknown. `%%` is
//! a literal `%`.
//!
//! [`Vars::path`] turns a path field into an absolute Linux path: variables
//! expanded, backslashes read as path separators, `.` and empty components
//! dropped. Windows paths (`C:\...`), UNC paths (`\\server\...`), relative
//! paths and paths with `..` are refused.

use super::fsops::{Fs, UserCreds};
use crate::cse::CseCtx;
use crate::sys::Sys;
use lgp_core::gpo::Scope;
use std::time::Duration;

/// Where computer shortcuts for the application menu go (`%StartMenuDir%`, `%ProgramsDir%`).
pub const COMPUTER_APPLICATIONS: &str = "/usr/local/share/applications";
/// XDG autostart for every user (`%StartUpDir%` in Computer Configuration, `%CommonStartUpDir%`).
pub const COMPUTER_AUTOSTART: &str = "/etc/xdg/autostart";

/// What a GPP variable is on Linux.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Value(String),
    /// A GPP variable with no Linux counterpart (here, or in this scope): why.
    NotMapped(String),
    /// Not a GPP variable: an environment variable, or nothing.
    Other,
}

/// A text with its variables expanded.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Expanded {
    pub text: String,
    /// `%NAME%` references that are neither GPP variables nor known
    /// environment variables: left in the text as they are.
    pub unresolved: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UserDirs {
    name: String,
    home: String,
    desktop: String,
    documents: String,
}

/// The GPP variables of one refresh (computer or user scope).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vars {
    scope: Scope,
    computer: Option<String>,
    domain: Option<String>,
    user: Option<UserDirs>,
    /// User scope: whose rights file operations run with.
    creds: Option<UserCreds>,
}

/// The most of `~/.config/user-dirs.dirs` lgp reads.
pub const MAX_USER_DIRS: u64 = 64 * 1024;

impl Vars {
    pub fn new(ctx: &CseCtx, scope: Scope) -> Vars {
        let read = |p: &str| ctx.sys.read_string_opt(p).ok().flatten().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let computer = ctx
            .cfg
            .map(|c| c.computer_account.trim_end_matches('$').to_ascii_uppercase())
            .filter(|n| !n.is_empty())
            .or_else(|| read("/proc/sys/kernel/hostname").or_else(|| read("/etc/hostname")).and_then(|h| h.split('.').next().map(str::to_ascii_uppercase)));
        let domain = ctx.cfg.map(|c| c.domain.clone()).filter(|d| !d.is_empty());
        let creds = match scope {
            Scope::User => ctx.user.map(|u| UserCreds::of(ctx.sys, u)),
            Scope::Machine => None,
        };
        let user = match scope {
            Scope::User => ctx.user.filter(|u| u.home.starts_with('/')).map(|u| {
                let home = u.home.trim_end_matches('/').to_owned();
                let dirs = user_dirs(ctx.sys, creds.clone(), &home);
                UserDirs {
                    name: crate::source::Principal::sam_account_name(&u.name).to_owned(),
                    desktop: xdg_dir(&dirs, &home, "XDG_DESKTOP_DIR", "Desktop"),
                    documents: xdg_dir(&dirs, &home, "XDG_DOCUMENTS_DIR", "Documents"),
                    home,
                }
            }),
            Scope::Machine => None,
        };
        Vars { scope, computer, domain, user, creds }
    }

    /// The file operations of this scope: as the user in User Configuration
    /// (an unknown user refuses them all), as root otherwise.
    pub fn fs<'a>(&self, sys: &'a Sys) -> Fs<'a> {
        match self.scope {
            Scope::User => Fs::new(sys, Some(self.creds.clone().unwrap_or(UserCreds { uid: 0, gid: 0, groups: Vec::new() }))),
            Scope::Machine => Fs::new(sys, None),
        }
    }

    /// What `%name%` is on Linux.
    pub fn lookup(&self, name: &str) -> Lookup {
        use Lookup::{NotMapped, Value};
        let user = |f: &dyn Fn(&UserDirs) -> String| match (&self.user, self.scope) {
            (Some(u), _) => Value(f(u)),
            (None, Scope::User) => NotMapped("is not known: the user's home folder is not known".into()),
            (None, Scope::Machine) => NotMapped("is a user's folder or name: there is no user in Computer Configuration".into()),
        };
        let by_scope = |computer: &str, f: &dyn Fn(&UserDirs) -> String| match self.scope {
            Scope::Machine => Value(computer.to_owned()),
            Scope::User => user(f),
        };
        match name.to_ascii_lowercase().as_str() {
            "computername" => self.computer.clone().map(Value).unwrap_or_else(|| NotMapped("is not known yet".into())),
            "domainname" => self.domain.clone().map(Value).unwrap_or_else(|| NotMapped("is not known: the computer is not joined".into())),
            "logonuser" | "username" => user(&|u| u.name.clone()),
            "programdata" | "commonappdatadir" | "allusersprofile" => Value("/var/lib".into()),
            "userprofile" | "homepath" => user(&|u| u.home.clone()),
            "homedrive" => user(&|_| String::new()),
            "appdatadir" | "appdata" => user(&|u| format!("{}/.config", u.home)),
            "localappdatadir" | "localappdata" => user(&|u| format!("{}/.local/share", u.home)),
            "desktopdir" if self.scope == Scope::Machine => {
                NotMapped("has no Linux counterpart in Computer Configuration: Linux has no desktop shared by all users".into())
            }
            "desktopdir" => user(&|u| u.desktop.clone()),
            "mydocumentsdir" => user(&|u| u.documents.clone()),
            "startmenudir" | "programsdir" => by_scope(COMPUTER_APPLICATIONS, &|u| format!("{}/.local/share/applications", u.home)),
            "commonstartmenudir" | "commonprogramsdir" => Value(COMPUTER_APPLICATIONS.into()),
            "startupdir" => by_scope(COMPUTER_AUTOSTART, &|u| format!("{}/.config/autostart", u.home)),
            "commonstartupdir" => Value(COMPUTER_AUTOSTART.into()),
            "tempdir" | "temp" | "tmp" => Value("/tmp".into()),
            "systemdrive"
            | "windir"
            | "windowsdir"
            | "systemroot"
            | "systemdir"
            | "programfiles"
            | "programfilesdir"
            | "programfiles(x86)"
            | "programfilesx86"
            | "commonprogramfiles"
            | "commonprogramfilesdir"
            | "commonprogramfilesx86dir"
            | "commondesktopdir"
            | "favoritesdir"
            | "commonfavoritesdir"
            | "recentdocumentsdir"
            | "sendtodir"
            | "netplacesdir"
            | "commonmydocumentsdir"
            | "resultcode"
            | "tracefile" => NotMapped("is a Windows folder or value with no Linux counterpart".into()),
            _ => Lookup::Other,
        }
    }

    /// Expands `%NAME%` references: GPP variables first, then `env`. An
    /// unknown name is kept as it is and listed in [`Expanded::unresolved`]; a
    /// GPP variable with no Linux counterpart is an error naming it.
    pub fn expand(&self, text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Expanded, String> {
        let mut out = Expanded::default();
        let mut rest = text;
        while let Some(i) = rest.find('%') {
            out.text.push_str(&rest[..i]);
            let after = &rest[i + 1..];
            let Some(j) = after.find('%') else {
                out.text.push('%');
                rest = after;
                continue;
            };
            let name = &after[..j];
            if name.is_empty() {
                // `%%`: a literal percent sign.
                out.text.push('%');
                rest = &after[1..];
                continue;
            }
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || "_()-.".contains(c)) {
                // Not a reference ("50% or 60%"): the first `%` is text.
                out.text.push('%');
                rest = after;
                continue;
            }
            match self.lookup(name) {
                Lookup::Value(v) => out.text.push_str(&v),
                Lookup::NotMapped(why) => return Err(format!("%{name}% {why}")),
                Lookup::Other => match env(name) {
                    Some(v) => out.text.push_str(&v),
                    None => {
                        out.unresolved.push(name.to_owned());
                        out.text.push_str(&format!("%{name}%"));
                    }
                },
            }
            rest = &after[j + 1..];
        }
        out.text.push_str(rest);
        Ok(out)
    }

    /// A path field as an absolute Linux path, or why it is not one.
    pub fn path(&self, text: &str) -> Result<String, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("no path is set".into());
        }
        let e = self.expand(text, &|_| None)?;
        if let Some(name) = e.unresolved.first() {
            return Err(format!("%{name}% in {} is not a variable lgp knows", quote(text)));
        }
        if e.text.starts_with("\\\\") || e.text.starts_with("//") {
            return Err(format!("{} is a network (UNC) path, not a Linux path", quote(text)));
        }
        clean(&e.text.replace('\\', "/")).map_err(|why| {
            if e.text == text {
                format!("{} {why}", quote(text))
            } else {
                format!("{} (expanded: {}) {why}", quote(text), quote(&e.text))
            }
        })
    }
}

/// `"text"` for messages: Windows paths keep single backslashes; control characters are escaped.
pub fn quote(s: &str) -> String {
    if s.chars().any(char::is_control) {
        format!("{s:?}")
    } else {
        format!("\"{s}\"")
    }
}

/// An absolute path without `.`, `..` or empty components, or why not.
pub fn normalize(p: &str) -> Result<String, String> {
    clean(p).map_err(|why| format!("{} {why}", quote(p)))
}

fn clean(p: &str) -> Result<String, &'static str> {
    if !p.starts_with('/') {
        return Err("is not an absolute Linux path");
    }
    if p.chars().any(char::is_control) {
        return Err("contains a control character");
    }
    let mut parts = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err("contains \"..\""),
            c => parts.push(c),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

/// `~/.config/user-dirs.dirs`, read as the user (never as root), without
/// following a link below the home folder, at most [`MAX_USER_DIRS`] bytes,
/// within a few seconds; empty when that fails.
fn user_dirs(sys: &Sys, creds: Option<UserCreds>, home: &str) -> String {
    let Some(creds) = creds else { return String::new() };
    let mut fs = Fs::new(sys, Some(creds));
    fs.timeout = Duration::from_secs(10);
    let Ok(home) = fs.resolve(home) else { return String::new() };
    match fs.read(&format!("{home}/.config/user-dirs.dirs"), MAX_USER_DIRS) {
        Ok(Some((bytes, _))) => String::from_utf8_lossy(&bytes).into_owned(),
        Ok(None) => String::new(),
        Err(e) => {
            log::warn!("{home}/.config/user-dirs.dirs not read: {e:#}");
            String::new()
        }
    }
}

/// `XDG_*_DIR` from the text of `~/.config/user-dirs.dirs` (only `$HOME/...`
/// or absolute values), or `~/<default>`.
fn xdg_dir(text: &str, home: &str, key: &str, default: &str) -> String {
    for line in text.lines() {
        let Some(v) = line.trim().strip_prefix(key).and_then(|r| r.strip_prefix('=')) else { continue };
        let v = v.trim().trim_matches('"');
        let v = match v.strip_prefix("$HOME") {
            Some(r) if r.is_empty() || r.starts_with('/') => format!("{home}{r}"),
            Some(_) => continue,
            None => v.to_owned(),
        };
        if let Ok(v) = normalize(&v) {
            if v != "/" {
                return v;
            }
        }
    }
    format!("{home}/{default}")
}

#[cfg(test)]
pub mod testing {
    //! Helpers for preference CSE tests.
    use crate::cse::testing::Harness;
    use crate::cse::GpoDir;
    use lgp_core::resolve::AppliedGpo;

    /// Adds GPO `name` with `<scope>/Preferences/<rel>` = `xml`, after the others.
    pub fn gpo(h: &mut Harness, name: &str, scope: &str, rel: &str, xml: &str) {
        let dir = h.dir.path().join(format!("gpo-{name}"));
        let file = dir.join(scope).join("Preferences").join(rel);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, xml).unwrap();
        let guid = format!("{{{}}}", name.to_ascii_uppercase());
        h.gpo_dirs.retain(|g| g.applied.name != name);
        h.gpo_dirs.push(GpoDir { applied: AppliedGpo { guid, name: name.into(), som: "dom".into(), enforced: false, version: 1 }, dir });
    }

    /// A user for user-scope tests (home `/home/jdoe` under the fake root).
    pub fn jdoe() -> crate::cse::UserInfo {
        crate::cse::UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::Harness;
    use crate::cse::UserInfo;

    fn vars(h: &Harness, scope: Scope, user: Option<&UserInfo>) -> Vars {
        let ctx = CseCtx {
            sys: &h.sys,
            settings: lgp_core::defs::Settings::new(lgp_core::defs::Definitions::builtin(), &h.reg),
            state: &mut crate::state::State::default(),
            distro: &h.distro,
            cfg: Some(&h.cfg),
            directory: None,
            gpo_dirs: &[],
            user,
            target: &h.target,
            changes: Vec::new(),
            warnings: Vec::new(),
            items: Vec::new(),
            owner: "t".into(),
        };
        Vars::new(&ctx, scope)
    }

    #[test]
    fn user_dirs_are_read_carefully() {
        let h = Harness::new();
        let user = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let desktop = |h: &Harness| match vars(h, Scope::User, Some(&user)).lookup("DesktopDir") {
            Lookup::Value(v) => v,
            other => panic!("{other:?}"),
        };
        // Too large: not read (64 KiB at most), so the default.
        let big = format!("XDG_DESKTOP_DIR=\"$HOME/Big\"\n{}", "#".repeat(MAX_USER_DIRS as usize));
        h.put("/home/jdoe/.config/user-dirs.dirs", &big);
        assert_eq!(desktop(&h), "/home/jdoe/Desktop");
        // ~/.config as a link: not followed.
        std::fs::remove_dir_all(h.sys.path("/home/jdoe/.config")).unwrap();
        h.put("/elsewhere/user-dirs.dirs", "XDG_DESKTOP_DIR=\"$HOME/Linked\"\n");
        std::os::unix::fs::symlink("/elsewhere", h.sys.path("/home/jdoe/.config")).unwrap();
        assert_eq!(desktop(&h), "/home/jdoe/Desktop");
        // A FIFO does not block.
        std::fs::remove_file(h.sys.path("/home/jdoe/.config")).unwrap();
        std::fs::create_dir_all(h.sys.path("/home/jdoe/.config")).unwrap();
        let fifo = std::ffi::CString::new(h.sys.path("/home/jdoe/.config/user-dirs.dirs").to_string_lossy().into_owned()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        assert_eq!(desktop(&h), "/home/jdoe/Desktop");
        // A regular, small file is read.
        std::fs::remove_file(h.sys.path("/home/jdoe/.config/user-dirs.dirs")).unwrap();
        h.put("/home/jdoe/.config/user-dirs.dirs", "XDG_DESKTOP_DIR=\"$HOME/Bureau\"\n");
        assert_eq!(desktop(&h), "/home/jdoe/Bureau");
    }

    #[test]
    fn the_variable_map() {
        let h = Harness::new();
        let user = UserInfo { name: "jdoe@corp.example.com".into(), uid: 1500, gid: 1500, home: "/home/jdoe/".into() };
        h.put("/home/jdoe/.config/user-dirs.dirs", "# comment\nXDG_DESKTOP_DIR=\"$HOME/Schreibtisch\"\nXDG_DOCUMENTS_DIR=\"$HOMEX/x\"\n");
        let c = vars(&h, Scope::Machine, None);
        let u = vars(&h, Scope::User, Some(&user));
        let v = |vars: &Vars, n: &str| match vars.lookup(n) {
            Lookup::Value(v) => Some(v),
            _ => None,
        };
        assert_eq!(v(&c, "ComputerName").as_deref(), Some("LINUX01"));
        assert_eq!(v(&c, "DOMAINNAME").as_deref(), Some("corp.example.com"));
        assert_eq!(v(&c, "ProgramData").as_deref(), Some("/var/lib"));
        assert_eq!(v(&c, "StartMenuDir").as_deref(), Some(COMPUTER_APPLICATIONS));
        assert_eq!(v(&c, "StartUpDir").as_deref(), Some(COMPUTER_AUTOSTART));
        assert_eq!(v(&u, "StartMenuDir").as_deref(), Some("/home/jdoe/.local/share/applications"));
        assert_eq!(v(&u, "ProgramsDir").as_deref(), Some("/home/jdoe/.local/share/applications"));
        assert_eq!(v(&u, "CommonProgramsDir").as_deref(), Some(COMPUTER_APPLICATIONS));
        assert_eq!(v(&u, "UserProfile").as_deref(), Some("/home/jdoe"));
        assert_eq!(v(&u, "LogonUser").as_deref(), Some("jdoe"));
        assert_eq!(v(&u, "DesktopDir").as_deref(), Some("/home/jdoe/Schreibtisch"));
        assert_eq!(v(&u, "MyDocumentsDir").as_deref(), Some("/home/jdoe/Documents"), "$HOMEX is not $HOME");
        assert_eq!(v(&u, "AppDataDir").as_deref(), Some("/home/jdoe/.config"));
        for n in ["UserProfile", "DesktopDir", "LogonUser", "AppDataDir"] {
            assert!(matches!(c.lookup(n), Lookup::NotMapped(_)), "{n} in computer scope");
        }
        for n in ["SystemDrive", "WinDir", "ProgramFiles", "CommonDesktopDir"] {
            assert!(matches!(u.lookup(n), Lookup::NotMapped(_)), "{n}");
        }
        assert_eq!(c.lookup("PATH"), Lookup::Other);
    }

    #[test]
    fn paths() {
        let h = Harness::new();
        let user = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let c = vars(&h, Scope::Machine, None);
        let u = vars(&h, Scope::User, Some(&user));
        assert_eq!(c.path("/opt/app/app.conf"), Ok("/opt/app/app.conf".into()));
        assert_eq!(c.path(" /opt//app/./x/ "), Ok("/opt/app/x".into()));
        assert_eq!(c.path("%ProgramData%\\Acme\\app.conf"), Ok("/var/lib/Acme/app.conf".into()));
        assert_eq!(u.path("%HOMEDRIVE%%HOMEPATH%\\notes.txt"), Ok("/home/jdoe/notes.txt".into()));
        assert_eq!(u.path("%UserProfile%/x"), Ok("/home/jdoe/x".into()));
        assert_eq!(c.path("/srv/%ComputerName%"), Ok("/srv/LINUX01".into()));
        let err = |r: Result<String, String>| r.unwrap_err();
        assert!(err(c.path("C:\\ProgramData\\x")).contains("not an absolute Linux path"));
        assert!(err(c.path("%SystemDrive%\\x")).contains("%SystemDrive%"));
        assert!(err(c.path("%WinDir%\\x")).contains("no Linux counterpart"));
        assert!(err(c.path("%UserProfile%\\x")).contains("no user in Computer Configuration"));
        assert!(err(c.path("%DesktopDir%\\x")).contains("no desktop shared by all users"));
        assert!(err(c.path("%FOO%/x")).contains("%FOO%"));
        assert!(err(c.path("\\\\server\\share\\x")).contains("UNC"));
        assert!(err(c.path("/opt/../etc/passwd")).contains(".."));
        assert!(err(c.path("relative/x")).contains("absolute"));
        assert!(err(c.path("/opt/a\nb")).contains("control"));
        assert!(err(c.path("")).contains("no path"));
    }

    #[test]
    fn expansion() {
        let h = Harness::new();
        let c = vars(&h, Scope::Machine, None);
        let env = |n: &str| (n == "PATH").then(|| "/usr/bin:/bin".to_owned());
        let e = c.expand("%PATH%:/opt/%ComputerName%/bin", &env).unwrap();
        assert_eq!(e.text, "/usr/bin:/bin:/opt/LINUX01/bin");
        assert!(e.unresolved.is_empty());
        let e = c.expand("100%% sure, 50% or %UNKNOWN% %", &env).unwrap();
        assert_eq!(e.text, "100% sure, 50% or %UNKNOWN% %");
        assert_eq!(e.unresolved, vec!["UNKNOWN".to_string()]);
        assert!(c.expand("%SystemRoot%\\x", &env).is_err());
    }
}
