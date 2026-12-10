//! Group Policy Preferences variables (`%LogonUser%`, `%ComputerName%`,
//! `%UserProfile%`, `%DesktopDir%`, ...) on Linux: the one place that says what
//! each one means here. Every preference type that takes a path or text
//! expands it with [`Vars`]; the caller fills in the facts (computer name,
//! domain, the user's home and XDG folders) for the refresh.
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
//! | `%TempDir%`, `%Temp%`, `%Tmp%` | not mapped (see below) | `/tmp` |
//! | `%SystemDrive%`, `%WinDir%`, `%WindowsDir%`, `%SystemRoot%`, `%SystemDir%`, `%ProgramFiles%`, `%ProgramFilesDir%`, `%CommonProgramFilesDir%`, `%CommonDesktopDir%`, `%FavoritesDir%`, ... | not mapped | not mapped |
//!
//! `%Temp%` is not known in Computer Configuration: `/tmp` is anyone's, so a
//! path in it would let a user plant what a root task or a computer setting
//! uses. `%SystemDrive%` is not mapped either: a Windows path built on it
//! (`%SystemDrive%\ProgramData\x`) has no Linux meaning, and lgp does not guess
//! one.
//!
//! Names are case-insensitive. A "not mapped" variable makes the item skip
//! with a warning naming the variable. Any other `%NAME%` is not a GPP
//! variable: in a path it is an error (lgp does not guess), in an environment
//! variable's value the caller looks it up ([`Vars::expand`]'s `env`) and
//! leaves it as it is when unknown. `%%` is a literal `%`.
//!
//! [`Vars::path`] turns a path field into an absolute Linux path: variables
//! expanded, backslashes read as path separators, `.` and empty components
//! dropped. Windows paths (`C:\...`), UNC paths (`\\server\...`), relative
//! paths and paths with `..` are refused. [`linux_path`] is the plain mapping
//! for a path already expanded (scheduled task programs and start folders).

use crate::gpo::Scope;

/// Where computer shortcuts for the application menu go (`%StartMenuDir%`, `%ProgramsDir%`).
pub const COMPUTER_APPLICATIONS: &str = "/usr/local/share/applications";
/// XDG autostart for every user (`%StartUpDir%` in Computer Configuration, `%CommonStartUpDir%`).
pub const COMPUTER_AUTOSTART: &str = "/etc/xdg/autostart";
/// The most of `~/.config/user-dirs.dirs` lgp reads.
pub const MAX_USER_DIRS: u64 = 64 * 1024;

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

/// The user of a User Configuration refresh, as the variables see them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDirs {
    /// The account name without its domain (`jdoe`).
    pub name: String,
    /// The home folder, without a trailing slash.
    pub home: String,
    pub desktop: String,
    pub documents: String,
}

impl UserDirs {
    /// `name`'s folders under `home`; `user_dirs` is the text of the user's
    /// `~/.config/user-dirs.dirs` (empty when it could not be read).
    pub fn new(name: &str, home: &str, user_dirs: &str) -> UserDirs {
        let home = home.trim_end_matches('/').to_owned();
        UserDirs {
            name: name.to_owned(),
            desktop: xdg_dir(user_dirs, &home, "XDG_DESKTOP_DIR", "Desktop"),
            documents: xdg_dir(user_dirs, &home, "XDG_DOCUMENTS_DIR", "Documents"),
            home,
        }
    }
}

/// The GPP variables of one refresh (computer or user scope).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vars {
    scope: Scope,
    computer: Option<String>,
    domain: Option<String>,
    /// User scope: the user, `None` when the home folder is not known.
    user: Option<UserDirs>,
}

impl Vars {
    /// The variables of `scope`. `user` is ignored in Computer Configuration.
    pub fn new(scope: Scope, computer: Option<String>, domain: Option<String>, user: Option<UserDirs>) -> Vars {
        let user = user.filter(|_| scope == Scope::User);
        Vars { scope, computer: computer.filter(|c| !c.is_empty()), domain: domain.filter(|d| !d.is_empty()), user }
    }

    pub fn scope(&self) -> Scope {
        self.scope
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
            "tempdir" | "temp" | "tmp" => match self.scope {
                Scope::User => Value("/tmp".into()),
                Scope::Machine => NotMapped(
                    "is not known in Computer Configuration: /tmp is writable by every user, so a path in it would let a user plant what lgp uses as root"
                        .into(),
                ),
            },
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

    /// The value of a GPP variable lgp knows in this scope.
    pub fn get(&self, name: &str) -> Option<String> {
        match self.lookup(name) {
            Lookup::Value(v) => Some(v),
            _ => None,
        }
    }

    /// Expands `%NAME%` references: GPP variables first, then `env`. An
    /// unknown name is kept as it is and listed in [`Expanded::unresolved`]; a
    /// GPP variable with no Linux counterpart is an error naming it.
    pub fn expand(&self, text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Expanded, String> {
        let mut out = Expanded::default();
        let mut failed = None;
        out.text = self.replace(text, &mut |name| match self.lookup(name) {
            Lookup::Value(v) => Some(v),
            Lookup::NotMapped(why) => {
                failed.get_or_insert_with(|| format!("%{name}% {why}"));
                None
            }
            Lookup::Other => {
                let v = env(name);
                if v.is_none() {
                    out.unresolved.push(name.to_owned());
                }
                v
            }
        });
        match failed {
            Some(why) => Err(why),
            None => Ok(out),
        }
    }

    /// Like [`Vars::expand`] without environment variables, for fields that
    /// take only GPP variables (a task's program or account). `Err(name)`: the
    /// first variable that is not mapped or not known, as written.
    pub fn expand_strict(&self, text: &str) -> Result<String, String> {
        let mut unknown = None;
        let out = self.replace(text, &mut |name| {
            let v = self.get(name);
            if v.is_none() {
                unknown.get_or_insert_with(|| name.to_owned());
            }
            v
        });
        match unknown {
            Some(name) => Err(name),
            None => Ok(out),
        }
    }

    /// Like [`Vars::expand_strict`], but variables lgp does not know stay as written.
    pub fn expand_known(&self, text: &str) -> String {
        self.replace(text, &mut |name| self.get(name))
    }

    /// Replaces each `%name%` with `value(name)`, keeping it as written when
    /// that is `None`. `%%` is a literal `%`; a `%` that starts no name is text.
    fn replace(&self, text: &str, value: &mut dyn FnMut(&str) -> Option<String>) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(i) = rest.find('%') {
            out.push_str(&rest[..i]);
            let after = &rest[i + 1..];
            let Some(j) = after.find('%') else {
                out.push('%');
                rest = after;
                continue;
            };
            let name = &after[..j];
            if name.is_empty() {
                // `%%`: a literal percent sign.
                out.push('%');
                rest = &after[1..];
                continue;
            }
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || "_()-.".contains(c)) {
                // Not a reference ("50% or 60%"): the first `%` is text.
                out.push('%');
                rest = after;
                continue;
            }
            match value(name) {
                Some(v) => out.push_str(&v),
                None => {
                    out.push('%');
                    out.push_str(name);
                    out.push('%');
                }
            }
            rest = &after[j + 1..];
        }
        out.push_str(rest);
        out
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

/// The Linux path for a path from a preference item, variables already
/// expanded: an absolute Linux path as it is, a Windows path without a drive
/// letter with its backslashes turned into slashes. `None`: no Linux
/// counterpart (a drive letter, a UNC path, a relative path).
pub fn linux_path(path: &str) -> Option<String> {
    let p = path.trim();
    if p.is_empty() || p.chars().any(char::is_control) || p.starts_with("\\\\") || p.starts_with("//") {
        return None;
    }
    if !p.starts_with('/') && !p.starts_with('\\') {
        return None;
    }
    Some(p.replace('\\', "/"))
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
mod tests {
    use super::*;

    fn vars() -> Vars {
        Vars::new(Scope::User, Some("LINUX01".into()), Some("corp.example.com".into()), Some(UserDirs::new("jdoe", "/home/jdoe", "")))
    }

    #[test]
    fn expands_known_variables_case_insensitively() {
        let v = vars();
        assert_eq!(v.expand_strict(r"\\fs01\home\%LOGONUSER%").unwrap(), r"\\fs01\home\jdoe");
        assert_eq!(v.expand_strict("%logonuser%-%ComputerName%").unwrap(), "jdoe-LINUX01");
        assert_eq!(v.expand_strict("%ProgramFiles(x86)%"), Err("ProgramFiles(x86)".to_string()), "not mapped");
        assert_eq!(v.expand_strict("50% off, 100%").unwrap(), "50% off, 100%", "a % that starts no name is kept");
        assert_eq!(v.expand_strict("%%LogonUser%").unwrap(), "%LogonUser%", "%% is a literal %");
        assert_eq!(v.expand_strict("a %Unknown% b %Other%"), Err("Unknown".to_string()));
        assert_eq!(v.expand_known("%Unknown% %LogonUser% %WinDir%"), "%Unknown% jdoe %WinDir%");
        assert_eq!(v.get("homepath").as_deref(), Some("/home/jdoe"));
    }

    #[test]
    fn windows_paths_on_linux() {
        let v = vars();
        let lp = |s: &str| linux_path(&v.expand_strict(s).unwrap());
        assert_eq!(lp("/usr/local/bin/backup.sh").as_deref(), Some("/usr/local/bin/backup.sh"));
        assert_eq!(lp(r"%HomeDrive%%HomePath%\bin\x.sh").as_deref(), Some("/home/jdoe/bin/x.sh"));
        assert_eq!(lp(r"\opt\tools\run.sh").as_deref(), Some("/opt/tools/run.sh"));
        assert_eq!(v.expand_strict(r"%SystemDrive%\opt\tools\run.sh"), Err("SystemDrive".to_string()), "not guessed");
        for none in [r"C:\Windows\System32\cmd.exe", r"\\server\share\x.sh", "relative/x.sh", "", "/a\nb"] {
            assert_eq!(linux_path(none), None, "{none:?}");
        }
    }

    #[test]
    fn temp_is_known_in_user_scope_only() {
        let c = Vars::new(Scope::Machine, Some("LINUX01".into()), None, Some(UserDirs::new("jdoe", "/home/jdoe", "")));
        for n in ["Temp", "TEMP", "TempDir", "Tmp"] {
            assert!(matches!(c.lookup(n), Lookup::NotMapped(ref why) if why.contains("/tmp")), "{n}");
            assert_eq!(vars().get(n).as_deref(), Some("/tmp"), "{n}");
        }
        assert_eq!(c.expand_strict(r"%TEMP%\job.sh"), Err("TEMP".to_string()));
        assert!(c.path("%Temp%/x").unwrap_err().contains("%Temp%"));
        assert_eq!(c.get("LogonUser"), None, "a user given for a computer refresh is ignored");
    }

    #[test]
    fn xdg_user_dirs() {
        let text = "# comment\nXDG_DESKTOP_DIR=\"$HOME/Schreibtisch\"\nXDG_DOCUMENTS_DIR=\"$HOMEX/x\"\nXDG_MUSIC_DIR=\"/\"\n";
        let u = UserDirs::new("jdoe", "/home/jdoe/", text);
        assert_eq!(u.home, "/home/jdoe");
        assert_eq!(u.desktop, "/home/jdoe/Schreibtisch");
        assert_eq!(u.documents, "/home/jdoe/Documents", "$HOMEX is not $HOME");
        assert_eq!(xdg_dir("XDG_DESKTOP_DIR=\"/srv/../etc\"\n", "/home/jdoe", "XDG_DESKTOP_DIR", "Desktop"), "/home/jdoe/Desktop");
        assert_eq!(xdg_dir("XDG_DESKTOP_DIR=\"/data/desk\"\n", "/home/jdoe", "XDG_DESKTOP_DIR", "Desktop"), "/data/desk");
    }
}
