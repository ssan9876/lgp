//! lgp: Linux Group Policy.
//!
//! Joins Linux computers to Active Directory and applies Group Policy to them
//! the way Windows does: same GPOs, same GPMC, same precedence rules.

// println! and friends are refused outside tests (clippy.toml, disallowed-macros).
#![cfg_attr(test, allow(clippy::disallowed_macros))]

mod ad;
mod config;
mod cse;
mod daemon;
mod distro;
mod engine;
mod exit;
mod hosts;
mod join;
mod link;
mod outfile;
mod pam;
mod pam_setup;
mod rsop;
mod rsop_html;
mod sessions;
mod source;
mod sssd_config;
mod state;
mod state_paths;
mod sys;
mod units;

use ad::AdSource;
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use config::Config;
use cse::UserInfo;
use engine::Engine;
use exit::Exit;
use lgp_core::admx;
use lgp_core::defs::{Definitions, Element};
use rsop::Rsop;
use source::Principal;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use sys::Sys;

/// `println!` to [`exit::Stdout`], so that a reader closing the pipe does not panic.
macro_rules! out {
    ($($arg:tt)*) => {
        writeln!(exit::Stdout, $($arg)*)?
    };
}

/// `eprintln!` that drops a line standard error cannot take (its reader went
/// away), so that the command still ends with its own exit code, not a panic's 101.
macro_rules! to_stderr {
    ($($arg:tt)*) => {
        let _ = writeln!(std::io::stderr(), $($arg)*);
    };
}

#[derive(Parser)]
#[command(name = "lgp", version, about = "Linux Group Policy: join Linux to Active Directory and apply GPOs like Windows does")]
struct Cli {
    /// More output (-v info, -vv debug)
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,
    /// Operate on this directory as if it were / (testing)
    #[arg(long, global = true, hide = true)]
    root: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Join this computer to an Active Directory domain
    Join(join::JoinArgs),
    /// Leave the domain and undo every setting GPOs applied
    Leave(join::LeaveArgs),
    /// Refresh Group Policy now (like gpupdate)
    Update {
        /// Re-download every GPO instead of using cached copies (like gpupdate /force)
        #[arg(long)]
        force: bool,
        /// Refresh user policy for this domain user instead of computer policy
        #[arg(long)]
        user: Option<String>,
        /// Show what would change without changing anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Show the result of the last refresh (like gpresult)
    Result {
        /// Show the user policy result for this user
        #[arg(long)]
        user: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
        /// Write a self-contained HTML report to FILE (`-` for stdout), like gpresult /h:
        /// the computer's result, plus --user's or --all-users'
        #[arg(long, value_name = "FILE", conflicts_with = "json")]
        html: Option<PathBuf>,
        /// With --html: add every user's saved result
        // conflicts_with json too: clap waives `requires = "html"` when html
        // conflicts with a flag given, so `--all-users --json` printed the
        // computer's JSON and exited 0.
        #[arg(long, requires = "html", conflicts_with_all = ["user", "json"])]
        all_users: bool,
    },
    /// Background refresh loop (run by lgp.service)
    #[command(hide = true)]
    Daemon,
    /// Run GPO scripts (run by lgp-scripts.service and the PAM hook)
    #[command(hide = true)]
    Scripts {
        phase: Phase,
        #[arg(long)]
        user: Option<String>,
    },
    /// PAM session hook (run by pam_exec)
    #[command(hide = true)]
    Pam,
    /// Write the Linux ADMX/ADML templates for GPMC
    ///
    /// Copy LinuxGP.admx to \\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\ and
    /// en-US\LinuxGP.adml to ...\PolicyDefinitions\en-US\ (create PolicyDefinitions by
    /// copying C:\Windows\PolicyDefinitions if your domain has no Central Store yet).
    Admx {
        /// Output directory
        #[arg(long, default_value = "admx")]
        out: PathBuf,
        /// Language folder for the ADML file
        #[arg(long, default_value = "en-US")]
        lang: String,
    },
    /// List the Linux policies and where they are stored
    Policies,
}

#[derive(Clone, Copy, ValueEnum)]
enum Phase {
    Startup,
    Shutdown,
    Logon,
    Logoff,
}

fn require_root(cli: &Cli) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    if cli.root.is_none() && unsafe { libc::geteuid() } != 0 {
        bail!("this command must be run as root (try sudo)");
    }
    Ok(())
}

/// Computer policy refresh: domain if joined and reachable, cache otherwise,
/// Local Group Policy only if not joined. The domain controller: the one
/// `lgp join --dc` left for this refresh, else the preferred one of lgp.toml,
/// else discovery's, each falling back to the next ([`AdSource::connect_after`]).
pub fn update_machine(sys: &Sys, force: bool) -> Result<Rsop> {
    let _lock = engine::lock(sys)?;
    let cfg = Config::load(sys)?;
    let engine = Engine::new(sys, cfg.as_ref());
    match &cfg {
        None => engine.refresh(None, &Principal::Machine, None, vec![]),
        Some(c) => match AdSource::connect_after(sys, c, force, ad::preferred::Asker::Refresh, true) {
            Ok(src) => engine.refresh(Some(&src), &Principal::Machine, None, vec![]),
            Err(e) => {
                log::error!("{e:#}");
                engine.refresh(None, &Principal::Machine, None, vec![format!("{e:#}")])
            }
        },
    }
}

/// User policy refresh for one domain user.
/// A user refresh; `logon` when it runs at the user's logon (the PAM session hook).
pub fn update_user(sys: &Sys, user: &UserInfo, logon: Option<cse::Logon>, lock_timeout_secs: u64) -> Result<Rsop> {
    let _lock = {
        // A logon says it waits, so that a background refresh lets it go first.
        let _waiting = logon.as_ref().and_then(|_| engine::LogonPending::new(sys));
        engine::lock_within(sys, Some(std::time::Duration::from_secs(lock_timeout_secs)))?
    };
    user_refresh(sys, user, logon, None)
}

/// The daemon's background refresh of a logged-on user's policy: it lets a
/// logon waiting for the lock go first (failing with [`engine::Yielded`]),
/// before it starts and between extensions.
pub fn update_user_background(sys: &Sys, user: &UserInfo, lock_timeout_secs: u64) -> Result<Rsop> {
    let _lock = engine::lock_within(sys, Some(std::time::Duration::from_secs(lock_timeout_secs)))?;
    let pending = || engine::logon_pending(sys);
    if pending() {
        return Err(engine::Yielded.into());
    }
    user_refresh(sys, user, None, Some(&pending))
}

fn user_refresh(sys: &Sys, user: &UserInfo, logon: Option<cse::Logon>, yield_to: Option<&dyn Fn() -> bool>) -> Result<Rsop> {
    let cfg = Config::require(sys)?;
    let mut engine = Engine::new(sys, Some(&cfg));
    let principal = Principal::User { name: user.name.clone(), ccache: logon.as_ref().and_then(|l| l.ccache.clone()) };
    // A logon does not ask a preferred domain controller whose failure is recorded.
    let asker = if logon.is_some() { ad::preferred::Asker::Logon } else { ad::preferred::Asker::Refresh };
    engine.logon = logon;
    engine.yield_to = yield_to;
    match AdSource::connect(sys, &cfg, false, asker) {
        Ok(src) => engine.refresh(Some(&src), &principal, Some(user), vec![]),
        Err(e) => engine.refresh(None, &principal, Some(user), vec![format!("{e:#}")]),
    }
}

fn print_rsop(r: &Rsop, verbose: bool) -> Result<()> {
    write!(exit::Stdout, "{}", rsop::render(r, verbose))?;
    Ok(())
}

/// What `lgp result [--user USER] --json` prints: the saved result as
/// pretty-printed JSON, described by docs/schema/rsop.schema.json.
fn result_json(sys: &Sys, user: Option<&str>) -> Result<String> {
    Ok(serde_json::to_string_pretty(&rsop::load_required(sys, user)?)?)
}

/// Runs the command; an error is [`Exit::Failed`] (`main` prints it), or a
/// join or leave stopped by a signal ([`exit::Stopped`]).
fn run(cli: Cli) -> Result<Exit> {
    let dry = matches!(cli.command, Command::Update { dry_run: true, .. });
    let sys = match &cli.root {
        Some(root) => Sys::new(root.clone(), dry, Box::new(sys::RealRunner)),
        None => Sys::real(dry),
    };
    match &cli.command {
        Command::Join(args) => {
            require_root(&cli)?;
            join::join(&sys, args, &mut exit::Stdout)?;
        }
        Command::Leave(args) => {
            require_root(&cli)?;
            join::leave(&sys, args, &mut exit::Stdout)?;
        }
        Command::Update { force, user, .. } => {
            require_root(&cli)?;
            let r = match user {
                None => update_machine(&sys, *force)?,
                Some(name) => {
                    let info = pam::lookup_user(&sys, name)?.with_context(|| format!("unknown user {name}"))?;
                    update_user(&sys, &info, None, 3600)?
                }
            };
            print_rsop(&r, cli.verbose > 0)?;
            let failed = !r.errors.is_empty() || r.extensions.iter().any(|x| x.status == cse::CseStatus::Error);
            return Ok(if failed { Exit::RefreshErrors } else { Exit::Success });
        }
        Command::Result { user, html: Some(out), all_users, .. } => {
            let c = rsop_html::collect(&sys, user.as_deref(), *all_users)?;
            for note in &c.unreadable {
                to_stderr!("lgp: warning: left out of the report: {note}");
            }
            let report = rsop_html::render_html(&c, &rsop_html::HostInfo::read(&sys)?);
            if rsop_html::write_report(out, &report, &mut exit::Stdout)? {
                out!("Wrote {}", out.display());
            }
        }
        Command::Result { user, json: true, .. } => out!("{}", result_json(&sys, user.as_deref())?),
        Command::Result { user, .. } => print_rsop(&rsop::load_required(&sys, user.as_deref())?, true)?,
        Command::Daemon => {
            require_root(&cli)?;
            daemon::run(&sys)?;
        }
        Command::Scripts { phase, user } => {
            require_root(&cli)?;
            match (phase, user) {
                (Phase::Startup, _) => {
                    cse::scripts::run_phase(&sys, &state_paths::machine_scripts(), "Startup", None, 600)?;
                }
                (Phase::Shutdown, _) => {
                    cse::scripts::run_phase(&sys, &state_paths::machine_scripts(), "Shutdown", None, 600)?;
                }
                (Phase::Logon, Some(u)) => {
                    cse::scripts::run_phase(&sys, &state_paths::user_scripts(u), "Logon", Some(u), 600)?;
                }
                (Phase::Logoff, Some(u)) => {
                    cse::scripts::run_phase(&sys, &state_paths::user_scripts(u), "Logoff", Some(u), 600)?;
                }
                _ => bail!("logon and logoff scripts need --user"),
            }
        }
        Command::Pam => {
            if let Err(e) = pam::run(&sys) {
                log::warn!("{e:#}");
            }
        }
        Command::Admx { out, lang } => {
            let d = Definitions::builtin();
            let stem = admx::file_stem(d);
            let admx_name = PathBuf::from(format!("{stem}.admx"));
            let adml_name = Path::new(lang).join(format!("{stem}.adml"));
            const REFUSAL: &str = "lgp writes the templates only to new or regular files";
            let (admx_text, adml_text) = (admx::render_admx(d), admx::render_adml(d));
            outfile::write_tree(out, &[(&admx_name, admx_text.as_bytes()), (&adml_name, adml_text.as_bytes())], REFUSAL)?;
            out!("Wrote {} and {}", out.join(&admx_name).display(), out.join(&adml_name).display());
            out!("Copy them to \\\\<domain>\\SYSVOL\\<domain>\\Policies\\PolicyDefinitions\\ (and its {lang}\\ folder).");
            out!("The settings then appear in GPMC under Computer Configuration and User Configuration > Policies > Administrative Templates > Linux.");
        }
        Command::Policies => {
            let d = Definitions::builtin();
            for p in &d.policies {
                let (tree, hive) = match p.class {
                    lgp_core::defs::PolicyClass::User => ("User", "HKCU"),
                    _ => ("Computer", "HKLM"),
                };
                out!("{tree} Configuration > {} > {}  [{}]", d.category_path(&p.category), p.name, p.id);
                out!("    {hive}\\{}  {}", d.policy_key(p), p.id);
                for e in &p.elements {
                    let kind = match e {
                        Element::Boolean { .. } => "checkbox",
                        Element::Decimal { .. } => "number",
                        Element::Text { .. } => "text",
                        Element::MultiText { .. } => "multi-line text",
                        Element::Enum { .. } => "choice",
                        Element::List { explicit_value: true, .. } => "name/value list",
                        Element::List { .. } => "list",
                    };
                    out!("      {} ({kind})", e.label().trim_end_matches(':'));
                }
            }
        }
    }
    Ok(Exit::Success)
}

/// The PATH lgp should run with, or None if `current` already has every
/// standard system directory. pam_exec starts `lgp pam` with no PATH at all,
/// and then adcli, kinit and runuser (in sbin) cannot be found.
fn system_path(current: Option<&OsStr>) -> Option<OsString> {
    let mut dirs: Vec<PathBuf> = current.map(|p| std::env::split_paths(p).filter(|d| !d.as_os_str().is_empty()).collect()).unwrap_or_default();
    let before = dirs.len();
    for d in sys::BIN_DIRS {
        if !dirs.iter().any(|x| x == Path::new(d)) {
            dirs.push(PathBuf::from(d));
        }
    }
    if dirs.len() == before {
        return None;
    }
    std::env::join_paths(dirs).ok()
}

fn main() {
    if let Some(path) = system_path(std::env::var_os("PATH").as_deref()) {
        std::env::set_var("PATH", path);
    }
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            Exit::of_parse_error(&e).exit()
        }
    };
    let background = matches!(cli.command, Command::Daemon | Command::Pam | Command::Scripts { .. });
    let level = match (cli.verbose, background) {
        (0, false) => "warn",
        (0, true) | (1, _) => "info",
        _ => "debug",
    };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level)).format_timestamp(None).format_target(false).init();
    match run(cli) {
        Ok(exit) => exit.exit(),
        Err(e) => {
            to_stderr!("lgp: {e:#}");
            Exit::of_error(&e).exit()
        }
    }
}

#[cfg(test)]
mod cli_contract_tests;
#[cfg(test)]
mod compat_doc_tests;
#[cfg(test)]
mod json_schema_tests;
#[cfg(test)]
mod policy_doc_tests;
#[cfg(test)]
mod release_doc_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

    fn result_argv(root: &Path, args: &[&str]) -> Vec<String> {
        let mut argv = vec!["lgp".to_owned(), "--root".into(), root.display().to_string(), "result".into()];
        argv.extend(args.iter().map(|a| a.to_string()));
        argv
    }

    fn saved_rsop(principal: &str, scope: &str) -> Rsop {
        serde_json::from_value(serde_json::json!({
            "scope": scope, "principal": principal, "principal_dn": null, "time": "2026-12-10 09:00:00 +01:00",
            "online": true, "dc": "dc1.corp.example.com", "site": null, "applied": [], "denied": [], "extensions": [], "settings": [],
        }))
        .unwrap()
    }

    #[test]
    fn admx_out_writes_both_templates_and_refuses_what_is_not_a_regular_file() {
        use std::os::unix::fs::FileTypeExt;
        let d = tempfile::tempdir().unwrap();
        let stem = admx::file_stem(Definitions::builtin());
        let (admx_name, adml_name) = (format!("{stem}.admx"), format!("en-US/{stem}.adml"));
        let admx_cmd = |out: &Path| run(Cli::try_parse_from(["lgp", "admx", "--out", out.to_str().unwrap()]).unwrap());
        let refused = |out: &Path, file: &str, what: &str| {
            let err = format!("{:#}", admx_cmd(out).unwrap_err());
            let want = format!("{} is {what}, not a regular file; lgp writes the templates only to new or regular files", out.join(file).display());
            assert!(err.contains(&want), "{err}");
        };

        let ok = d.path().join("ok");
        assert_eq!(admx_cmd(&ok).unwrap(), Exit::Success);
        assert!(std::fs::read_to_string(ok.join(&admx_name)).unwrap().contains("<policyDefinitions "));
        assert!(std::fs::read_to_string(ok.join(&adml_name)).unwrap().contains("<policyDefinitionResources "));

        let victim = d.path().join("victim");
        std::fs::write(&victim, "keep me").unwrap();
        let s = d.path().join("s");
        std::fs::create_dir_all(s.join("en-US")).unwrap();
        std::os::unix::fs::symlink(&victim, s.join(&admx_name)).unwrap();
        refused(&s, &admx_name, "a symlink");
        assert_eq!(std::fs::read_link(s.join(&admx_name)).unwrap(), victim);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");

        // A fifo must be refused before any open: with no reader the open would block.
        let f = d.path().join("f");
        std::fs::create_dir_all(f.join("en-US")).unwrap();
        let c = std::ffi::CString::new(f.join(&adml_name).to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        refused(&f, &adml_name, "a fifo");
        assert!(std::fs::symlink_metadata(f.join(&adml_name)).unwrap().file_type().is_fifo());
        assert!(!f.join(&admx_name).exists(), "half the templates written");

        let g = d.path().join("g");
        std::fs::create_dir_all(g.join(&adml_name)).unwrap();
        std::fs::write(g.join(&adml_name).join("keep"), "x").unwrap();
        refused(&g, &adml_name, "a directory");
        assert_eq!(std::fs::read_to_string(g.join(&adml_name).join("keep")).unwrap(), "x");
    }

    /// Issue #30: a refused `--out` made `<target>/en-US` through the symlink
    /// first, and a symlinked `<out>/en-US` left LinuxGP.admx written.
    #[test]
    fn admx_out_through_a_symlink_makes_and_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let admx_cmd = |out: &Path, lang: &str| {
            format!("{:#}", run(Cli::try_parse_from(["lgp", "admx", "--out", out.to_str().unwrap(), "--lang", lang]).unwrap()).unwrap_err())
        };
        let target = d.path().join("target");
        std::fs::create_dir(&target).unwrap();

        let link = d.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = admx_cmd(&link, "en-US");
        assert!(err.contains(&format!("{} is a symlink", link.display())), "{err}");
        // Issue #46 (REV-html-followups-1): a trailing / or /. made the kernel
        // resolve the symlink before O_NOFOLLOW saw it.
        for spelled in [PathBuf::from(format!("{}/", link.display())), link.join("."), PathBuf::from(format!("{}//./", link.display()))] {
            let err = admx_cmd(&spelled, "en-US");
            assert!(err.contains(&format!("{} is a symlink", spelled.display())), "{err}");
        }
        let dangling = d.path().join("dangling");
        std::os::unix::fs::symlink(d.path().join("gone"), &dangling).unwrap();
        let err = admx_cmd(&dangling, "en-US");
        assert!(err.contains(&format!("{} is a symlink", dangling.display())), "{err}");
        let err = admx_cmd(&PathBuf::from(format!("{}/", dangling.display())), "en-US");
        assert!(err.contains("is a symlink"), "{err}");
        assert!(!d.path().join("gone").exists());

        let out = d.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::os::unix::fs::symlink(&target, out.join("en-US")).unwrap();
        let err = admx_cmd(&out, "en-US");
        assert!(err.contains(&format!("{} is a symlink", out.join("en-US").display())), "{err}");
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1, "only the en-US symlink");

        let err = admx_cmd(&d.path().join("fresh"), "../escape");
        assert!(err.contains("not a path of plain names"), "{err}");
        assert!(!d.path().join("escape").exists() && !d.path().join("fresh").exists());

        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0, "nothing made or written through a symlink");
    }

    #[test]
    fn path_gets_the_system_directories() {
        assert_eq!(system_path(None).unwrap(), ALL);
        assert_eq!(system_path(Some(OsStr::new(""))).unwrap(), ALL);
        assert_eq!(system_path(Some(OsStr::new("/opt/bin:/usr/bin:/bin"))).unwrap(), "/opt/bin:/usr/bin:/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin");
        assert_eq!(system_path(Some(OsStr::new(ALL))), None);
        assert_eq!(system_path(Some(OsStr::new("/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin:/opt/x"))), None);
    }

    #[test]
    fn result_html_writes_the_report_from_saved_results() {
        let (dir, sys, _fake) = sys::testing::sys();
        let out = dir.path().join("report.html");
        let cli = |args: &[&str]| Cli::try_parse_from(result_argv(dir.path(), args));
        let html = ["--html", out.to_str().unwrap()];

        // Never refreshed: fails with `lgp result`'s message, and writes nothing.
        assert_eq!(run(cli(&html).unwrap()).unwrap_err().to_string(), rsop::NOTHING_APPLIED);
        assert!(!out.exists());

        rsop::save(&sys, "machine", &saved_rsop("LINUX01$", "machine")).unwrap();
        rsop::save(&sys, "user-jdoe", &saved_rsop("jdoe", "user")).unwrap();
        rsop::save(&sys, "user-asmith", &saved_rsop("asmith", "user")).unwrap();
        // Each run starts with no report, so every assertion reads that run's file.
        let report = |extra: &[&str]| {
            let _ = std::fs::remove_file(&out);
            assert_eq!(run(cli(&[&html[..], extra].concat()).unwrap()).unwrap(), Exit::Success);
            std::fs::read_to_string(&out).unwrap()
        };
        let jdoe = "<span class=\"scope\">USER</span> jdoe";
        let asmith = "<span class=\"scope\">USER</span> asmith";

        let computer = report(&[]);
        assert!(computer.starts_with("<!DOCTYPE html>") && computer.contains("LINUX01$") && !computer.contains("USER</span>"));
        let one = report(&["--user", "jdoe"]);
        assert!(one.contains(jdoe) && !one.contains(asmith));
        let all = report(&["--all-users"]);
        let (a, j) = (all.find(asmith).expect("asmith's section"), all.find(jdoe).expect("jdoe's section"));
        assert!(all.find("LINUX01$").unwrap() < a && a < j);

        let err = format!("{:#}", run(cli(&[&html[..], &["--user", "nosuchuser"]].concat()).unwrap()).unwrap_err());
        assert!(err.contains("user nosuchuser"), "{err}");

        // --json with --html, and --all-users without --html, are usage errors.
        assert!(cli(&[&html[..], &["--json"]].concat()).is_err());
        assert!(cli(&["--all-users"]).is_err());
        assert!(cli(&["--all-users", "--json"]).is_err(), "clap waives --html when --json conflicts with it");
    }

    #[test]
    fn result_html_all_users_writes_the_report_past_an_unreadable_user_result() {
        let (dir, sys, _fake) = sys::testing::sys();
        let out = dir.path().join("all.html");
        rsop::save(&sys, "machine", &saved_rsop("LINUX01$", "machine")).unwrap();
        rsop::save(&sys, "user-jdoe", &saved_rsop("jdoe", "user")).unwrap();
        sys.write_file(format!("{}/rsop/user-broken.json", state_paths::STATE_DIR), b"{", 0o644).unwrap();
        let argv = result_argv(dir.path(), &["--html", out.to_str().unwrap(), "--all-users"]);
        assert_eq!(run(Cli::try_parse_from(argv).unwrap()).unwrap(), Exit::Success);
        let html = std::fs::read_to_string(&out).unwrap();
        assert!(html.contains("LINUX01$") && html.contains("<span class=\"scope\">USER</span> jdoe"), "{html}");
        assert!(html.contains("<h2 id=\"errors\">Errors</h2>") && html.contains("/var/lib/lgp/rsop/user-broken.json: EOF while parsing"), "{html}");
    }

    /// `main` turns an error from `run` into exit 1, so an error here is the command failing.
    #[test]
    fn result_without_a_saved_result_fails_the_same_in_every_form() {
        let (dir, sys, _fake) = sys::testing::sys();
        let result = |args: &[&str]| run(Cli::try_parse_from(result_argv(dir.path(), args)).unwrap());
        let err = |args: &[&str]| format!("{:#}", result(args).expect_err("must fail"));
        let forms: [&[&str]; 3] = [&[], &["--json"], &["--html", "-"]];

        for form in forms {
            assert_eq!(err(form), rsop::NOTHING_APPLIED, "{form:?}");
        }

        // A user's hint names the user: the computer's would send them to refresh the wrong principal.
        let missing = |user: &str| format!("no policy result is saved for user {user}: run `sudo lgp update --user {user}`, or log in as {user}");
        let jdoe = |form: &[&'static str]| [form, &["--user", "jdoe"]].concat();
        // No computer result either: --user is about the user, in every form.
        for form in forms {
            assert_eq!(err(&jdoe(form)), missing("jdoe"), "{form:?}");
        }
        rsop::save(&sys, "user-jdoe", &saved_rsop("jdoe", "user")).unwrap();
        // A file, not `-`: the report goes to the real stdout, past the test harness's capture.
        let out = dir.path().join("jdoe.html");
        for form in [&[][..], &["--json"], &["--html", out.to_str().unwrap()]] {
            assert_eq!(result(&[form, &["--user", "jdoe"]].concat()).unwrap(), Exit::Success, "{form:?}");
        }
        assert!(std::fs::read_to_string(&out).unwrap().contains(rsop::NOTHING_APPLIED));

        rsop::save(&sys, "machine", &saved_rsop("LINUX01$", "machine")).unwrap();
        for form in forms {
            assert_eq!(err(&[form, &["--user", "nosuchuser"]].concat()), missing("nosuchuser"), "{form:?}");
        }
        for form in [&[][..], &["--json"]] {
            assert_eq!(result(form).unwrap(), Exit::Success, "{form:?}");
        }
    }
}
