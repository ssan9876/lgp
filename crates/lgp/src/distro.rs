//! Distribution detection and the package-manager abstraction.

use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};
use std::collections::BTreeMap;

/// apt waits up to 10 minutes for the dpkg lock instead of failing at once: the
/// package's postinst restarts lgp.service during an `apt upgrade`, and that
/// refresh's Packages policy must wait for the upgrade to release the lock (also
/// unattended-upgrades during a join). Last on the command line, so the commands
/// still start with `apt-get install -y ...`; apt reads options anywhere.
const APT_WAIT_FOR_LOCK: [&str; 2] = ["-o", "DPkg::Lock::Timeout=600"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Debian,
    RedHat,
    Suse,
    Arch,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Distro {
    pub id: String,
    pub id_like: Vec<String>,
    pub version_id: String,
    pub name: String,
    pub pretty_name: String,
    pub version_codename: String,
    /// The Ubuntu release an Ubuntu derivative is built on (os-release's
    /// UBUNTU_CODENAME: `noble` on Linux Mint 22); empty when not given.
    pub ubuntu_codename: String,
    /// The Debian release a Debian derivative is built on (os-release's
    /// DEBIAN_CODENAME: `bookworm` on LMDE 6); empty when not given.
    pub debian_codename: String,
    pub family: Family,
}

impl Distro {
    pub fn detect(sys: &Sys) -> Distro {
        let text =
            sys.read_string_opt("/etc/os-release").ok().flatten().or_else(|| sys.read_string_opt("/usr/lib/os-release").ok().flatten()).unwrap_or_default();
        Self::from_os_release(&text)
    }

    pub fn from_os_release(text: &str) -> Distro {
        let mut kv = BTreeMap::new();
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                kv.insert(k.trim().to_owned(), v.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        }
        let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
        let id = get("ID").to_lowercase();
        let id_like: Vec<String> = get("ID_LIKE").to_lowercase().split_whitespace().map(str::to_owned).collect();
        let is = |names: &[&str]| names.iter().any(|n| id == *n || id_like.iter().any(|l| l == n));
        let family = if is(&["debian", "ubuntu"]) {
            Family::Debian
        } else if is(&["rhel", "fedora", "centos"]) {
            Family::RedHat
        } else if is(&["suse", "opensuse", "sles"]) {
            Family::Suse
        } else if is(&["arch"]) {
            Family::Arch
        } else {
            Family::Unknown
        };
        Distro {
            id,
            id_like,
            version_id: get("VERSION_ID"),
            name: get("NAME"),
            pretty_name: get("PRETTY_NAME"),
            version_codename: get("VERSION_CODENAME"),
            ubuntu_codename: get("UBUNTU_CODENAME"),
            debian_codename: get("DEBIAN_CODENAME"),
            family,
        }
    }

    /// Properties of `LinuxGP_OperatingSystem` for WMI filters.
    pub fn wmi_facts(&self, sys: &Sys) -> BTreeMap<String, String> {
        let read = |p: &str| sys.read_string_opt(p).ok().flatten().unwrap_or_default().trim().to_owned();
        let family = match self.family {
            Family::Debian => "debian",
            Family::RedHat => "redhat",
            Family::Suse => "suse",
            Family::Arch => "arch",
            Family::Unknown => "unknown",
        };
        [
            ("ID", self.id.clone()),
            ("IDLike", self.id_like.join(" ")),
            ("VersionID", self.version_id.clone()),
            ("VersionCodename", self.version_codename.clone()),
            ("Name", self.name.clone()),
            ("PrettyName", self.pretty_name.clone()),
            ("Family", family.to_owned()),
            ("Hostname", read("/proc/sys/kernel/hostname")),
            ("KernelRelease", read("/proc/sys/kernel/osrelease")),
            ("Architecture", std::env::consts::ARCH.to_owned()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }

    pub fn package_installed(&self, sys: &Sys, pkg: &str) -> Result<bool> {
        let out = match self.family {
            Family::Debian => {
                let o = sys.query(Cmd::new("dpkg-query").args(["-W", "-f=${Status}", pkg]))?;
                return Ok(o.ok() && o.stdout.contains("install ok installed"));
            }
            Family::RedHat | Family::Suse => sys.query(Cmd::new("rpm").args(["-q", "--quiet", pkg]))?,
            Family::Arch => sys.query(Cmd::new("pacman").args(["-Q", pkg]))?,
            Family::Unknown => bail!("unsupported distribution {:?}: no known package manager", self.id),
        };
        Ok(out.ok())
    }

    pub fn install_packages(&self, sys: &Sys, pkgs: &[String]) -> Result<()> {
        if pkgs.is_empty() {
            return Ok(());
        }
        match self.family {
            Family::Debian => {
                let _ =
                    sys.exec(Cmd::new("apt-get").args(["update", "-qq"]).args(APT_WAIT_FOR_LOCK).env("DEBIAN_FRONTEND", "noninteractive").timeout_secs(600));
                sys.exec_ok(
                    Cmd::new("apt-get")
                        .args(["install", "-y", "-q", "-o", "Dpkg::Options::=--force-confold"])
                        .args(pkgs.iter().cloned())
                        .args(APT_WAIT_FOR_LOCK)
                        .env("DEBIAN_FRONTEND", "noninteractive")
                        .timeout_secs(1800),
                )?;
            }
            Family::RedHat => {
                sys.exec_ok(Cmd::new("dnf").args(["install", "-y", "-q"]).args(pkgs.iter().cloned()).timeout_secs(1800))?;
            }
            Family::Suse => {
                sys.exec_ok(Cmd::new("zypper").args(["--non-interactive", "install", "--no-recommends"]).args(pkgs.iter().cloned()).timeout_secs(1800))?;
            }
            Family::Arch => {
                sys.exec_ok(Cmd::new("pacman").args(["-S", "--noconfirm", "--needed"]).args(pkgs.iter().cloned()).timeout_secs(1800))?;
            }
            Family::Unknown => bail!("unsupported distribution {:?}: install {} manually", self.id, pkgs.join(" ")),
        }
        Ok(())
    }

    pub fn remove_packages(&self, sys: &Sys, pkgs: &[String]) -> Result<()> {
        if pkgs.is_empty() {
            return Ok(());
        }
        match self.family {
            Family::Debian => {
                sys.exec_ok(
                    Cmd::new("apt-get")
                        .args(["remove", "-y", "-q"])
                        .args(pkgs.iter().cloned())
                        .args(APT_WAIT_FOR_LOCK)
                        .env("DEBIAN_FRONTEND", "noninteractive")
                        .timeout_secs(1800),
                )?;
            }
            Family::RedHat => {
                sys.exec_ok(Cmd::new("dnf").args(["remove", "-y", "-q"]).args(pkgs.iter().cloned()).timeout_secs(1800))?;
            }
            Family::Suse => {
                sys.exec_ok(Cmd::new("zypper").args(["--non-interactive", "remove"]).args(pkgs.iter().cloned()).timeout_secs(1800))?;
            }
            Family::Arch => {
                sys.exec_ok(Cmd::new("pacman").args(["-R", "--noconfirm"]).args(pkgs.iter().cloned()).timeout_secs(1800))?;
            }
            Family::Unknown => bail!("unsupported distribution {:?}", self.id),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families() {
        let d = Distro::from_os_release("ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n");
        assert_eq!(d.family, Family::Debian);
        assert_eq!(d.version_id, "24.04");
        assert_eq!(Distro::from_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"").family, Family::RedHat);
        assert_eq!(Distro::from_os_release("ID=fedora").family, Family::RedHat);
        assert_eq!(Distro::from_os_release("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"").family, Family::Suse);
        assert_eq!(Distro::from_os_release("ID=endeavouros\nID_LIKE=arch").family, Family::Arch);
        assert_eq!(Distro::from_os_release("ID=alpine").family, Family::Unknown);
    }

    #[test]
    fn ubuntu_codename() {
        let mint = Distro::from_os_release("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\nVERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\n");
        assert_eq!((mint.version_codename.as_str(), mint.ubuntu_codename.as_str()), ("wilma", "noble"));
        assert_eq!(Distro::from_os_release("ID=pop\nID_LIKE=\"ubuntu debian\"\nUBUNTU_CODENAME=\"jammy\"").ubuntu_codename, "jammy");
        assert_eq!(Distro::from_os_release("ID=debian\nVERSION_CODENAME=trixie").ubuntu_codename, "");
        let lmde = Distro::from_os_release("ID=linuxmint\nID_LIKE=debian\nVERSION_CODENAME=faye\nDEBIAN_CODENAME=bookworm\n");
        assert_eq!((lmde.version_codename.as_str(), lmde.debian_codename.as_str(), lmde.family), ("faye", "bookworm", Family::Debian));
        assert_eq!(Distro::from_os_release("ID=debian\nVERSION_CODENAME=trixie").debian_codename, "");
    }

    #[test]
    fn apt_waits_for_the_dpkg_lock() {
        let (_d, sys, fake) = crate::sys::testing::sys();
        let debian = Distro::from_os_release("ID=debian");
        debian.install_packages(&sys, &["htop".into()]).unwrap();
        debian.remove_packages(&sys, &["htop".into()]).unwrap();
        let cmds = fake.commands();
        assert_eq!(cmds.len(), 3, "{cmds:?}");
        for c in &cmds {
            assert!(c.starts_with("apt-get ") && c.ends_with(" -o DPkg::Lock::Timeout=600"), "{c}");
        }
    }
}
