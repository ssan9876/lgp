//! Issue #98: `dnf remove lgp` on a joined computer also removed sssd, adcli and
//! every other package lgp's .rpm had pulled in (dnf's
//! `clean_requirements_on_remove`, on by default), so domain logins stopped; a
//! later `apt autoremove` does the same on Debian and Ubuntu. So join marks the
//! packages it relies on as installed by the user, and leave puts back the marks
//! join changed, and only those.
//!
//! SUSE and Arch need none of this: `zypper remove` and `pacman -R` leave a
//! removed package's dependencies installed unless told otherwise.
use super::required_packages;
use crate::distro::{Distro, Family};
use crate::sys::{Cmd, Sys};
use anyhow::Result;

/// How long a mark waits, for a package manager that is running to finish.
const MARK_SECS: u64 = 300;

/// The packages join keeps when lgp is removed: those it relies on, and those
/// lgp's package only recommends (packaging/nfpm.yaml), whose policies' settings
/// stop working without them.
fn packages_to_keep(family: Family) -> Vec<&'static str> {
    let recommended: &[&str] = match family {
        Family::Debian => &["nftables", "libpam-pwquality"],
        Family::RedHat => &["nftables"],
        Family::Suse | Family::Arch | Family::Unknown => return Vec::new(),
    };
    required_packages(family).into_iter().chain(recommended.iter().copied()).collect()
}

/// Which of [`packages_to_keep`] are installed and marked as another package's
/// dependency: what removing that package takes along.
///
/// Checked in containers of Rocky 8.10 (dnf 4.7), Rocky 9.9 (dnf 4.14), Fedora 43
/// (dnf5 5.2.18) and Ubuntu 22.04: dnf4 prints `dependency` and a blank line after
/// each entry, dnf5 `Dependency` (`Weak Dependency` for a recommended package);
/// both and `apt-mark showauto` leave out a package that is not installed or not known.
pub(super) fn dependencies(sys: &Sys, family: Family) -> Result<Vec<String>> {
    let pkgs = packages_to_keep(family);
    let names = |text: &str| text.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    let marked = match family {
        Family::Debian => names(&sys.query_ok(Cmd::new("apt-mark").arg("showauto").args(pkgs.iter().copied()))?.stdout),
        Family::RedHat => sys
            .query_ok(
                Cmd::new("dnf").args(["-q", "repoquery", "--installed", "--qf", "%{name} %{reason}\\n"]).args(pkgs.iter().copied()).timeout_secs(MARK_SECS),
            )?
            .stdout
            .lines()
            .filter_map(|l| l.trim().split_once(' '))
            .filter(|(_, reason)| reason.to_ascii_lowercase().contains("dependency"))
            .map(|(name, _)| name.to_owned())
            .collect(),
        Family::Suse | Family::Arch | Family::Unknown => Vec::new(),
    };
    Ok(pkgs.into_iter().filter(|p| marked.iter().any(|m| m == p)).map(str::to_owned).collect())
}

/// The command that marks `pkgs` as installed by the user (`by_user`) or as
/// dependencies. dnf5 (Fedora 41 and later) renamed dnf4's subcommands.
fn mark(sys: &Sys, family: Family, pkgs: &[String], by_user: bool) -> Result<Cmd> {
    let cmd = if family == Family::Debian {
        Cmd::new("apt-mark").arg(if by_user { "manual" } else { "auto" })
    } else {
        let dnf5 = sys.query(Cmd::new("dnf").arg("--version"))?.stdout.contains("dnf5");
        let verb = match (dnf5, by_user) {
            (true, true) => "user",
            (true, false) => "dependency",
            (false, true) => "install",
            (false, false) => "remove",
        };
        Cmd::new("dnf").args(["-y", "-q", "mark", verb])
    };
    Ok(cmd.args(pkgs.iter().cloned()).timeout_secs(MARK_SECS))
}

/// Marks `pkgs` ([`dependencies`], measured before join installed anything: `apt-get
/// install` marks them itself, dnf does not) as installed by the user. Returns
/// those that are now, for leave to put back, and a warning when some are not:
/// the join goes on, only removing lgp's package would take them along.
pub(super) fn keep(sys: &Sys, family: Family, pkgs: &[String]) -> (Vec<String>, Option<String>) {
    if pkgs.is_empty() {
        return (Vec::new(), None);
    }
    let run = |cmd: Cmd| sys.exec_ok(cmd).map(drop);
    let shown = |cmd: &Result<Cmd>| cmd.as_ref().map(Cmd::display).unwrap_or_default();
    let cmd = mark(sys, family, pkgs, true);
    let display = shown(&cmd);
    let Err(e) = cmd.and_then(run) else { return (pkgs.to_vec(), None) };
    // Only the marks that did change are recorded; none when that is not known.
    let still = dependencies(sys, family).unwrap_or_else(|_| pkgs.to_vec());
    let (failed, marked): (Vec<String>, Vec<String>) = pkgs.iter().cloned().partition(|p| still.contains(p));
    let warning = (!failed.is_empty()).then(|| {
        let by_hand = if display.is_empty() { String::new() } else { format!("; to keep them, run `{display}`") };
        format!(
            "{} stay marked as dependencies of other packages ({e:#}): removing lgp's package while joined, or a later autoremove, can remove them, \
             and domain logins with them{by_hand}",
            failed.join(", ")
        )
    });
    (marked, warning)
}

/// Leave: marks `pkgs` (what [`keep`] changed) as dependencies again, but for
/// those no longer installed. Returns a warning when that fails.
pub(super) fn put_back(sys: &Sys, distro: &Distro, pkgs: &[String]) -> Option<String> {
    let installed: Vec<String> = pkgs.iter().filter(|p| distro.package_installed(sys, p).unwrap_or(false)).cloned().collect();
    if installed.is_empty() {
        return None;
    }
    let marked = mark(sys, distro.family, &installed, false).and_then(|cmd| sys.exec_ok(cmd));
    marked.err().map(|e| format!("{} stay marked as installed by you, as lgp join marked them ({e:#})", installed.join(", ")))
}
