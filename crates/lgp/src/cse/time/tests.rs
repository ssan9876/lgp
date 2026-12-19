use super::*;
use crate::cse::testing::{Harness, Val};
use crate::cse::CseStatus;
use crate::distro::Distro;
use crate::sys::testing::install;
use lgp_core::registry::Source;
use lgp_core::regpol::{PolEntry, RegValue};

/// Debian's chrony.conf (trimmed): a confdir, DHCP's and the admin's sourcedir, a pool.
const DEBIAN_CHRONY: &str = "# Welcome to the chrony configuration file.\n\
confdir /etc/chrony/conf.d\n\
\n\
# Use Debian vendor zone.\n\
pool 2.debian.pool.ntp.org iburst\n\
\n\
sourcedir /run/chrony-dhcp\n\
sourcedir /etc/chrony/sources.d\n\
\n\
driftfile /var/lib/chrony/chrony.drift\n\
makestep 1 3\n";

/// Rocky 9's /etc/chrony.conf (trimmed): no include lgp can use, and no newline at the end.
const ROCKY_CHRONY: &str = "# Use public servers from the pool.ntp.org project.\n\
pool 2.rocky.pool.ntp.org iburst\n\
server ntp.example.net iburst\n\
\n\
# Use NTP servers from DHCP.\n\
sourcedir /run/chrony-dhcp\n\
\n\
driftfile /var/lib/chrony/drift\n\
makestep 1.0 3";

/// openSUSE Leap 16's /usr/etc/chrony.conf (trimmed); its pool is in /usr/etc/chrony.d.
const SUSE_CHRONY: &str = "! pool pool.ntp.org iburst\n\
driftfile /var/lib/chrony/drift\n\
makestep 1.0 3\n\
confdir /etc/chrony.d /usr/etc/chrony.d\n\
sourcedir /run/chrony-dhcp\n";
const SUSE_POOL: &str = "pool 2.opensuse.pool.ntp.org iburst\n";

const ADCLI_INFO: &str = "adcli info -- corp.example.com";

/// `adcli info` naming `picked` (in `picked_site`) out of `dcs`, for a computer in `site`.
fn adcli(h: &Harness, picked: &str, picked_site: &str, dcs: &str, site: &str) {
    let out = format!(
        "[domain]\ndomain-name = corp.example.com\ndomain-short = CORP\ndomain-forest = corp.example.com\n\
         domain-controller = {picked}\ndomain-controller-site = {picked_site}\ndomain-controller-flags = pdc gc ldap ds kdc timeserv\n\
         domain-controller-usable = yes\ndomain-controllers = {dcs}\n[computer]\ncomputer-site = {site}\n"
    );
    h.fake.respond(ADCLI_INFO, 0, &out);
}

fn debian_chrony() -> Harness {
    let h = Harness::new();
    install(&h.sys, "chronyd");
    h.put("/etc/chrony/chrony.conf", DEBIAN_CHRONY);
    h.put("/etc/chrony/sources.d/.keep", "");
    h
}

fn rocky_chrony() -> Harness {
    let mut h = Harness::new();
    h.distro = Distro::from_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"");
    install(&h.sys, "chronyd");
    h.put("/etc/chrony.conf", ROCKY_CHRONY);
    h
}

fn timesyncd() -> Harness {
    let h = Harness::new();
    h.put("/usr/lib/systemd/systemd-timesyncd", "");
    h
}

fn w32time(h: &mut Harness, kind: &str, ntp_server: Option<&str>) {
    let mut e = vec![PolEntry::new(W32TIME_PARAMETERS, "Type", &RegValue::String(kind.into()))];
    if let Some(s) = ntp_server {
        e.push(PolEntry::new(W32TIME_PARAMETERS, "NtpServer", &RegValue::String(s.into())));
    }
    h.reg.apply(&e, &Source::new("{WIN}", "Windows Time"));
}

fn these_servers(h: &mut Harness, keep: bool) {
    h.enable(
        "TimeServers",
        &[("Source", Val::Str("list")), ("Servers", Val::List(&["ntp1.corp.example.com", "10.0.0.5"])), ("KeepDistributionServers", Val::Num(keep as u32))],
    );
}

fn count(h: &Harness, cmd: &str) -> usize {
    h.fake.commands().iter().filter(|c| *c == cmd).count()
}

/// AC1: chrony with a sourcedir gets a sources file and a reload; the
/// distribution's pool stays when asked to; unset removes it and reloads again.
#[test]
fn chrony_sources_file_with_the_distribution_servers_kept() {
    let mut h = debian_chrony();
    these_servers(&mut h, true);
    let r = h.run(&TimeSync);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    let f = h.file("/etc/chrony/sources.d/lgp.sources").unwrap();
    assert!(f.ends_with("server ntp1.corp.example.com iburst\nserver 10.0.0.5 iburst\n"), "{f}");
    assert!(!f.contains("maxdistance"), "listed servers keep chrony's default");
    assert!(h.file("/etc/chrony/conf.d/lgp.conf").is_none());
    assert_eq!(h.file("/etc/chrony/chrony.conf").unwrap(), DEBIAN_CHRONY, "the pool stays");
    assert!(h.fake.ran("chronyc reload sources"));
    assert!(!h.fake.ran("systemctl try-restart"), "{:?}", h.fake.commands());
    assert!(!h.fake.ran("adcli"), "no domain controllers asked for");

    let n = h.fake.commands().len();
    assert!(h.run(&TimeSync).changes.is_empty(), "nothing to do the second time");
    assert!(!h.fake.commands()[n..].iter().any(|c| c.starts_with("chronyc")));

    h.clear();
    h.run(&TimeSync);
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").is_none());
    assert_eq!(count(&h, "chronyc reload sources"), 2);
    assert!(h.state.files.is_empty());
}

/// AC1, AC3: without the distribution's servers, its pool lines are commented
/// out (also in other sources files) and chrony restarts; revert restores every
/// file byte for byte.
#[test]
fn chrony_turns_off_the_distribution_pool_and_restores_it() {
    let mut h = debian_chrony();
    let vendor = "# Ubuntu's pools\npool ntp.ubuntu.com iburst maxsources 4\n";
    h.put("/etc/chrony/sources.d/ubuntu-ntp-pools.sources", vendor);
    these_servers(&mut h, false);
    let r = h.run(&TimeSync);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    let conf = h.file("/etc/chrony/chrony.conf").unwrap();
    assert!(conf.contains("\n#lgp-off: pool 2.debian.pool.ntp.org iburst\n"), "{conf}");
    assert!(conf.contains("\nsourcedir /etc/chrony/sources.d\n"));
    assert_eq!(h.file("/etc/chrony/sources.d/ubuntu-ntp-pools.sources").unwrap(), "# Ubuntu's pools\n#lgp-off: pool ntp.ubuntu.com iburst maxsources 4\n");
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").unwrap().contains("server 10.0.0.5 iburst\n"));
    assert!(h.fake.ran("systemctl try-restart chrony"));
    assert!(!h.fake.ran("chronyc"), "a restart reads the sources too");

    // A refresh builds the copies from the originals again: nothing changes.
    assert!(h.run(&TimeSync).changes.is_empty());

    h.clear();
    h.run(&TimeSync);
    assert_eq!(h.file("/etc/chrony/chrony.conf").unwrap(), DEBIAN_CHRONY);
    assert_eq!(h.file("/etc/chrony/sources.d/ubuntu-ntp-pools.sources").unwrap(), vendor);
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").is_none());
    assert_eq!(count(&h, "systemctl try-restart chrony"), 2);
}

/// AC2, AC3 (RHEL): "Domain controllers" from adcli, the one in the computer's
/// site first, at most four; chrony.conf has no include lgp can use, so the
/// servers and the DCs' maxdistance are appended to it and the pool commented
/// out; revert restores it byte for byte.
#[test]
fn chrony_without_an_include_gets_the_site_dcs_in_its_configuration() {
    let mut h = rocky_chrony();
    adcli(
        &h,
        "dc3.corp.example.com",
        "Branch",
        "dc1.corp.example.com dc2.corp.example.com dc3.corp.example.com DC4.corp.example.com dc5.corp.example.com",
        "Branch",
    );
    h.enable("TimeServers", &[]);
    let r = h.run(&TimeSync);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert!(h.fake.ran(ADCLI_INFO));
    let conf = h.file("/etc/chrony.conf").unwrap();
    assert!(
        conf.starts_with(
            "# Use public servers from the pool.ntp.org project.\n#lgp-off: pool 2.rocky.pool.ntp.org iburst\n#lgp-off: server ntp.example.net iburst\n"
        ),
        "{conf}"
    );
    assert!(
        conf.ends_with(
            "makestep 1.0 3\n\n# Time servers set by Linux Group Policy (lgp):\nserver dc3.corp.example.com iburst\nserver dc1.corp.example.com iburst\n\
             server dc2.corp.example.com iburst\nserver dc4.corp.example.com iburst\nmaxdistance 16\n"
        ),
        "{conf}"
    );
    assert!(h.fake.ran("systemctl try-restart chronyd"));
    assert!(h.file("/run/chrony-dhcp/lgp.sources").is_none(), "DHCP's run-time sourcedir is not lgp's");

    h.clear();
    h.run(&TimeSync);
    assert_eq!(h.file("/etc/chrony.conf").unwrap(), ROCKY_CHRONY, "byte for byte");
    assert!(h.state.files.is_empty());
    assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
}

/// Debian's layout with domain controllers: the servers in the sources file,
/// maxdistance in the confdir (a sources file takes only sources).
#[test]
fn chrony_dcs_put_maxdistance_in_the_confdir() {
    let mut h = debian_chrony();
    adcli(&h, "dc1.corp.example.com", "HQ", "dc1.corp.example.com dc2.corp.example.com", "Branch");
    h.enable("TimeServers", &[("Source", Val::Str("dcs")), ("KeepDistributionServers", Val::Num(1))]);
    h.run(&TimeSync);
    let sources = h.file("/etc/chrony/sources.d/lgp.sources").unwrap();
    assert!(sources.ends_with("server dc1.corp.example.com iburst\nserver dc2.corp.example.com iburst\n"), "{sources}");
    assert!(!sources.contains("maxdistance"));
    assert!(h.file("/etc/chrony/conf.d/lgp.conf").unwrap().ends_with("\nmaxdistance 16\n"));
    assert_eq!(h.file("/etc/chrony/chrony.conf").unwrap(), DEBIAN_CHRONY);
    assert!(h.fake.ran("systemctl try-restart chrony"), "the confdir is read at start");

    // A sourcedir and no confdir: maxdistance goes to chrony.conf.
    let mut h = Harness::new();
    install(&h.sys, "chronyd");
    h.put("/etc/chrony/chrony.conf", "sourcedir /etc/chrony/sources.d\npool 2.debian.pool.ntp.org iburst\n");
    adcli(&h, "dc1.corp.example.com", "HQ", "dc1.corp.example.com", "HQ");
    h.enable("TimeServers", &[("KeepDistributionServers", Val::Num(1))]);
    h.run(&TimeSync);
    assert_eq!(
        h.file("/etc/chrony/chrony.conf").unwrap(),
        "sourcedir /etc/chrony/sources.d\npool 2.debian.pool.ntp.org iburst\n\n# Time servers set by Linux Group Policy (lgp):\nmaxdistance 16\n"
    );
    assert!(!h.file("/etc/chrony/sources.d/lgp.sources").unwrap().contains("maxdistance"));
}

/// A lost backup: the managed copy is rebuilt from itself, and does not grow.
#[test]
fn a_lost_backup_does_not_grow_chrony_conf() {
    let mut h = rocky_chrony();
    these_servers(&mut h, false);
    h.run(&TimeSync);
    let once = h.file("/etc/chrony.conf").unwrap();
    let backup = h.state.files["/etc/chrony.conf"].backup.clone().unwrap();
    std::fs::remove_file(h.sys.path(backup)).unwrap();
    let r = h.run(&TimeSync);
    assert!(r.changes.is_empty(), "{:?}", r.changes);
    assert_eq!(h.file("/etc/chrony.conf").unwrap(), once);
}

/// RHEL with the distribution's servers kept: only the servers are appended.
#[test]
fn chrony_keeps_the_pool_when_asked_to() {
    let mut h = rocky_chrony();
    these_servers(&mut h, true);
    h.run(&TimeSync);
    let conf = h.file("/etc/chrony.conf").unwrap();
    assert!(conf.starts_with(ROCKY_CHRONY), "{conf}");
    assert!(conf.ends_with("\nserver ntp1.corp.example.com iburst\nserver 10.0.0.5 iburst\n"));
}

/// The lab on openSUSE Leap 16 and Tumbleweed: there is no /etc/chrony.conf
/// (chronyd reads /usr/etc/chrony.conf), so lgp saw no chrony and set no time
/// servers. Now its servers go to /etc/chrony.d, the vendor files stay untouched,
/// and the distribution's pool (in /usr/etc/chrony.d/pool.conf) is turned off by
/// a copy of that file in /etc/chrony.d, which chrony reads instead; leave deletes it.
#[test]
fn opensuse_vendor_chrony_conf() {
    let mut h = Harness::new();
    install(&h.sys, "chronyd");
    h.put("/usr/etc/chrony.conf", SUSE_CHRONY);
    h.put("/usr/etc/chrony.d/pool.conf", SUSE_POOL);
    std::fs::create_dir_all(h.sys.path("/etc/chrony.d")).unwrap();
    these_servers(&mut h, false);
    let r = h.run(&TimeSync);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert!(h.file("/etc/chrony.d/lgp.conf").unwrap().ends_with("server ntp1.corp.example.com iburst\nserver 10.0.0.5 iburst\n"));
    assert_eq!(h.file("/etc/chrony.d/pool.conf").unwrap(), format!("{OFF_MARK}{SUSE_POOL}"));
    assert!(h.file("/etc/chrony.conf").is_none(), "chronyd would read it instead of the vendor file");
    assert_eq!(h.file("/usr/etc/chrony.conf").unwrap(), SUSE_CHRONY);
    assert_eq!(h.file("/usr/etc/chrony.d/pool.conf").unwrap(), SUSE_POOL);
    assert!(h.fake.ran("systemctl try-restart chronyd"));

    // A refresh finds its own copy in /etc/chrony.d and changes nothing.
    assert!(h.run(&TimeSync).changes.is_empty());

    // Keep the distribution's servers: the copy goes, the pool is back.
    these_servers(&mut h, true);
    h.run(&TimeSync);
    assert!(h.file("/etc/chrony.d/pool.conf").is_none());
    assert!(h.file("/etc/chrony.d/lgp.conf").is_some());

    // An admin's own /etc/chrony.d/pool.conf is the one chrony reads: lgp edits that one.
    let admin = "pool ntp.corp.example.com iburst\n";
    h.put("/etc/chrony.d/pool.conf", admin);
    these_servers(&mut h, false);
    h.run(&TimeSync);
    assert_eq!(h.file("/etc/chrony.d/pool.conf").unwrap(), format!("{OFF_MARK}{admin}"));
    h.clear();
    h.run(&TimeSync);
    assert_eq!(h.file("/etc/chrony.d/pool.conf").unwrap(), admin, "restored byte for byte");
    assert!(h.file("/etc/chrony.d/lgp.conf").is_none());
    assert!(h.state.files.is_empty(), "{:?}", h.state.files);
    assert_eq!(h.file("/usr/etc/chrony.d/pool.conf").unwrap(), SUSE_POOL);
}

/// A vendor chrony.conf without a confdir below /etc: lgp cannot place its servers and says so.
#[test]
fn a_vendor_chrony_conf_without_a_confdir_is_not_written() {
    let mut h = Harness::new();
    install(&h.sys, "chronyd");
    h.put("/usr/etc/chrony.conf", "pool 2.opensuse.pool.ntp.org iburst\nconfdir /usr/etc/chrony.d\n");
    these_servers(&mut h, true);
    let r = h.run(&TimeSync);
    assert_eq!(r.status, CseStatus::Error, "{r:?}");
    assert!(r.detail.as_deref().unwrap_or_default().contains("names no confdir below /etc"), "{r:?}");
    assert_eq!(h.file("/usr/etc/chrony.conf").unwrap(), "pool 2.opensuse.pool.ntp.org iburst\nconfdir /usr/etc/chrony.d\n");
    assert!(h.file("/etc/chrony.conf").is_none());
}

/// A confdir and no sourcedir: the servers go to the confdir, which needs a restart.
#[test]
fn chrony_confdir_without_a_sourcedir() {
    let mut h = Harness::new();
    install(&h.sys, "chronyd");
    let conf = "confdir /etc/chrony/conf.d\npool 2.debian.pool.ntp.org iburst\n";
    h.put("/etc/chrony/chrony.conf", conf);
    these_servers(&mut h, true);
    h.run(&TimeSync);
    assert!(h.file("/etc/chrony/conf.d/lgp.conf").unwrap().ends_with("server 10.0.0.5 iburst\n"));
    assert_eq!(h.file("/etc/chrony/chrony.conf").unwrap(), conf);
    assert!(h.fake.ran("systemctl try-restart chrony"));
    h.clear();
    h.run(&TimeSync);
    assert!(h.file("/etc/chrony/conf.d/lgp.conf").is_none());
    assert!(!h.sys.exists("/etc/chrony/conf.d"), "lgp made the folder");
}

/// AC1: systemd-timesyncd (Ubuntu 24.04 server) gets a drop-in and a restart.
#[test]
fn timesyncd_drop_in() {
    let mut h = timesyncd();
    these_servers(&mut h, false);
    let r = h.run(&TimeSync);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    let f = h.file(TIMESYNCD_DROPIN).unwrap();
    assert!(f.ends_with("[Time]\nNTP=ntp1.corp.example.com 10.0.0.5\nFallbackNTP=\n"), "{f}");
    assert!(h.fake.ran("systemctl try-restart systemd-timesyncd"));

    these_servers(&mut h, true);
    h.run(&TimeSync);
    assert!(h.file(TIMESYNCD_DROPIN).unwrap().ends_with("NTP=ntp1.corp.example.com 10.0.0.5\n"), "no FallbackNTP= with the distribution's servers kept");

    h.clear();
    h.run(&TimeSync);
    assert!(h.file(TIMESYNCD_DROPIN).is_none());
    assert!(!h.sys.exists("/etc/systemd/timesyncd.conf.d"));
    assert_eq!(count(&h, "systemctl try-restart systemd-timesyncd"), 3);
}

/// Both installed: the one that runs.
#[test]
fn both_installed_uses_the_one_that_runs() {
    let mut h = debian_chrony();
    h.put("/usr/lib/systemd/systemd-timesyncd", "");
    h.fake.respond("systemctl is-active --quiet chrony", 3, "");
    these_servers(&mut h, true);
    h.run(&TimeSync);
    assert!(h.file(TIMESYNCD_DROPIN).is_some());
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").is_none());

    // chrony started: the files move to chrony.
    h.fake.respond("systemctl is-active --quiet chrony", 0, "");
    h.run(&TimeSync);
    assert!(h.file(TIMESYNCD_DROPIN).is_none());
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").is_some());
    assert!(h.fake.ran("chronyc reload sources"));
}

/// AC2: adcli's order when its DC is not in the computer's site, with the DCs'
/// root distance; the native W32Time NT5DS and AllSync give the same file.
#[test]
fn domain_controllers_from_adcli_and_w32time_nt5ds_matches() {
    let mut linux = timesyncd();
    adcli(&linux, "dc2.corp.example.com", "HQ", "dc1.corp.example.com dc2.corp.example.com", "Branch");
    linux.enable("TimeServers", &[("Source", Val::Str("dcs"))]);
    linux.run(&TimeSync);
    let want = linux.file(TIMESYNCD_DROPIN).unwrap();
    assert!(want.ends_with("[Time]\nNTP=dc1.corp.example.com dc2.corp.example.com\nFallbackNTP=\nRootDistanceMaxSec=16\n"), "{want}");

    for kind in ["NT5DS", "AllSync"] {
        let mut windows = timesyncd();
        adcli(&windows, "dc2.corp.example.com", "HQ", "dc1.corp.example.com dc2.corp.example.com", "Branch");
        w32time(&mut windows, kind, Some("time.windows.com,0x9"));
        windows.run(&TimeSync);
        assert_eq!(windows.file(TIMESYNCD_DROPIN).unwrap(), want, "{kind}");
    }
}

/// AC2: `Type=NTP` uses NtpServer without the flags (and the default root
/// distance); TimeServers wins over W32Time; Disabled leaves the time alone even
/// with W32Time set; NoSync too.
#[test]
fn w32time_ntp_servers_and_precedence() {
    let mut h = timesyncd();
    w32time(&mut h, "NTP", Some("t1,0x9 t2,0x1"));
    h.run(&TimeSync);
    let f = h.file(TIMESYNCD_DROPIN).unwrap();
    assert!(f.contains("\nNTP=t1 t2\n") && !f.contains("RootDistanceMaxSec"), "{f}");

    these_servers(&mut h, false);
    h.run(&TimeSync);
    assert!(h.file(TIMESYNCD_DROPIN).unwrap().contains("\nNTP=ntp1.corp.example.com 10.0.0.5\n"), "TimeServers wins");

    h.disable("TimeServers");
    h.run(&TimeSync);
    assert!(h.file(TIMESYNCD_DROPIN).is_none(), "Disabled: left alone");

    h.clear();
    w32time(&mut h, "NoSync", Some("t1,0x9"));
    h.run(&TimeSync);
    assert!(h.file(TIMESYNCD_DROPIN).is_none());
    assert!(!h.fake.ran("adcli"));
}

#[test]
fn servers_from_the_windows_ntp_client_policy() {
    let get = |kind: Option<&str>, ntp: Option<&str>| {
        let mut h = Harness::new();
        if let Some(k) = kind {
            w32time(&mut h, k, ntp);
        }
        servers_from_w32time(&h.reg)
    };
    assert_eq!(get(None, None), None);
    assert_eq!(get(Some("NT5DS"), None), Some(Servers::DomainControllers));
    assert_eq!(get(Some("allsync"), None), Some(Servers::DomainControllers));
    assert_eq!(get(Some("NTP"), Some("t1,0x9  t2,0x1 t3")), Some(Servers::Hosts(vec!["t1".into(), "t2".into(), "t3".into()])));
    assert_eq!(get(Some("NTP"), None), Some(Servers::Hosts(vec![])));
    assert_eq!(get(Some("NoSync"), Some("t1")), Some(Servers::Leave));
}

/// adcli failing: the DCs found before are used; never found: nothing changes.
#[test]
fn adcli_failure_keeps_the_last_domain_controllers() {
    let mut h = timesyncd();
    h.enable("TimeServers", &[]);
    h.fake.respond(ADCLI_INFO, 1, "");
    let r = h.run(&TimeSync);
    assert!(h.file(TIMESYNCD_DROPIN).is_none());
    assert!(r.warnings[0].starts_with("cannot find the domain controllers (cannot find a domain controller for corp.example.com"), "{:?}", r.warnings);
    assert!(r.warnings[0].ends_with("time servers left as they are"), "{:?}", r.warnings);

    adcli(&h, "dc1.corp.example.com", "HQ", "dc1.corp.example.com", "HQ");
    h.run(&TimeSync);
    h.fake.respond(ADCLI_INFO, 1, "");
    let r = h.run(&TimeSync);
    assert!(r.warnings[0].ends_with("using those found before, dc1.corp.example.com"), "{:?}", r.warnings);
    assert!(h.file(TIMESYNCD_DROPIN).unwrap().contains("\nNTP=dc1.corp.example.com\n"));
    assert!(r.changes.is_empty());
}

/// A restart that failed is tried again at the next refresh, though no file changes.
#[test]
fn a_failed_restart_is_retried() {
    let mut h = timesyncd();
    these_servers(&mut h, false);
    h.fake.respond("systemctl try-restart systemd-timesyncd", 1, "");
    let r = h.run(&TimeSync);
    assert_eq!(r.status, CseStatus::Error);
    assert!(h.file(TIMESYNCD_DROPIN).is_some());
    h.fake.respond("systemctl try-restart systemd-timesyncd", 0, "");
    let r = h.run(&TimeSync);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert!(r.changes.is_empty());
    assert_eq!(count(&h, "systemctl try-restart systemd-timesyncd"), 2);
    h.run(&TimeSync);
    assert_eq!(count(&h, "systemctl try-restart systemd-timesyncd"), 2, "done once it worked");
}

/// Neither daemon: a warning, nothing written; invalid names are ignored.
#[test]
fn no_time_service_and_invalid_servers() {
    let mut h = Harness::new();
    these_servers(&mut h, false);
    let r = h.run(&TimeSync);
    assert_eq!(r.status, CseStatus::Ok);
    assert_eq!(r.warnings, ["neither chrony nor systemd-timesyncd is installed: time servers not set"]);
    assert!(h.fake.commands().is_empty(), "{:?}", h.fake.commands());
    assert!(h.state.files.is_empty());

    let mut h = timesyncd();
    h.enable("TimeServers", &[("Source", Val::Str("list")), ("Servers", Val::List(&["-oops", "a b", "ok.example.com", "OK.example.com"]))]);
    let r = h.run(&TimeSync);
    assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
    assert!(h.file(TIMESYNCD_DROPIN).unwrap().contains("\nNTP=ok.example.com\n"));
}

/// Writes local policy enabling the three System policies (Time servers with a list).
fn local_policy(sys: &Sys) {
    use crate::config::LOCAL_POLICY_DIR;
    use lgp_core::defs::Definitions;
    let d = Definitions::builtin();
    let mut entries = Vec::new();
    for (policy, values) in
        [("TimeServers", vec![("Source", "list")]), ("AutomaticUpdates", vec![("Mode", "security")]), ("JournaldLimits", vec![("Storage", "persistent")])]
    {
        let p = d.policy(policy).unwrap();
        let key = d.policy_key(p);
        entries.push(PolEntry::new(&key, policy, &RegValue::Dword(1)));
        for (el, v) in values {
            entries.push(PolEntry::new(&key, format!("{policy}_{el}"), &RegValue::String(v.into())));
        }
    }
    let servers = d.policy("TimeServers").unwrap();
    let list = d.list_key(servers, servers.elements.iter().find(|e| e.id() == "Servers").unwrap());
    entries.push(PolEntry::new(&list, "Item1", &RegValue::String("ntp1.corp.example.com".into())));
    put(sys, &format!("{LOCAL_POLICY_DIR}/Machine/Registry.pol"), &lgp_core::regpol::write(&entries));
}

fn put(sys: &Sys, p: &str, content: &[u8]) {
    std::fs::create_dir_all(sys.path(p).parent().unwrap()).unwrap();
    std::fs::write(sys.path(p), content).unwrap();
}

/// After `lgp leave`'s revert: each extension OK and none holds records.
fn assert_reverted(sys: &Sys, results: &[crate::cse::CseResult]) {
    for id in ["time", "updates", "journald"] {
        let r = results.iter().find(|r| r.id == id).unwrap();
        assert_eq!(r.status, CseStatus::Ok, "{id}: {:?}", r.detail);
    }
    let st = crate::state::State::load(sys).unwrap();
    assert!(st.files.is_empty(), "{:?}", st.files);
    for id in ["time", "updates", "journald"] {
        assert!(st.cse.get(id).is_none_or(|v| !crate::state::holds_records(v)), "{id}: {:?}", st.cse.get(id));
    }
}

/// AC8 (Debian family): `lgp leave` (the engine's revert_all) reverts the time
/// servers, the automatic updates and the journal.
#[test]
fn leave_reverts_the_three_system_policies() {
    use crate::cse::{journald::JOURNALD_DROPIN, updates::APT_CONF};
    use crate::engine::Engine;
    use crate::source::Principal;

    let (_d, sys, fake) = crate::sys::testing::sys();
    put(&sys, "/etc/os-release", b"ID=ubuntu\nID_LIKE=debian\nVERSION_ID=24.04\n");
    put(&sys, "/usr/lib/systemd/systemd-timesyncd", b"");
    fake.respond("dpkg-query -W -f=${Status} unattended-upgrades", 0, "install ok installed");
    local_policy(&sys);

    let engine = Engine::new(&sys, None);
    engine.refresh(None, &Principal::Machine, None, vec![]).unwrap();
    for f in [TIMESYNCD_DROPIN, APT_CONF, JOURNALD_DROPIN] {
        assert!(sys.exists(f), "{f}");
    }
    let results = engine.revert_all(Scope::Machine, None).unwrap();
    for f in [TIMESYNCD_DROPIN, APT_CONF, JOURNALD_DROPIN] {
        assert!(!sys.exists(f), "{f}");
    }
    assert_reverted(&sys, &results);
    assert!(fake.ran("systemctl restart systemd-journald"));
}

/// AC8 (RHEL family): the same on Rocky: chrony.conf and automatic.conf back
/// byte for byte, and the dnf-automatic timer lgp enabled disabled again.
#[test]
fn leave_reverts_the_three_system_policies_on_rhel() {
    use crate::cse::{journald::JOURNALD_DROPIN, updates::DNF_AUTOMATIC_CONF};
    use crate::engine::Engine;
    use crate::source::Principal;

    let (_d, sys, fake) = crate::sys::testing::sys();
    let automatic = "[commands]\nupgrade_type = default\ndownload_updates = yes\napply_updates = no\n";
    put(&sys, "/etc/os-release", b"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\n");
    install(&sys, "chronyd");
    put(&sys, "/etc/chrony.conf", ROCKY_CHRONY.as_bytes());
    put(&sys, DNF_AUTOMATIC_CONF, automatic.as_bytes());
    fake.respond("systemctl is-enabled dnf-automatic.timer", 1, "disabled\n");
    local_policy(&sys);

    let engine = Engine::new(&sys, None);
    engine.refresh(None, &Principal::Machine, None, vec![]).unwrap();
    assert!(std::fs::read_to_string(sys.path("/etc/chrony.conf")).unwrap().contains("server ntp1.corp.example.com iburst\n"));
    assert!(std::fs::read_to_string(sys.path(DNF_AUTOMATIC_CONF)).unwrap().contains("apply_updates = yes\n"));
    assert!(fake.ran("systemctl enable --now dnf-automatic.timer"));

    fake.respond("systemctl is-enabled dnf-automatic.timer", 0, "enabled\n");
    let results = engine.revert_all(Scope::Machine, None).unwrap();
    assert_eq!(std::fs::read_to_string(sys.path("/etc/chrony.conf")).unwrap(), ROCKY_CHRONY);
    assert_eq!(std::fs::read_to_string(sys.path(DNF_AUTOMATIC_CONF)).unwrap(), automatic);
    assert!(!sys.exists(JOURNALD_DROPIN));
    assert!(fake.ran("systemctl disable --now dnf-automatic.timer"));
    assert_reverted(&sys, &results);
}

#[test]
fn chrony_directives() {
    assert_eq!(chrony_dirs(DEBIAN_CHRONY), (Some("/etc/chrony/sources.d".into()), vec!["/etc/chrony/conf.d".into()]));
    assert_eq!(chrony_dirs(ROCKY_CHRONY), (None, vec![]));
    assert_eq!(chrony_dirs(SUSE_CHRONY), (None, vec!["/etc/chrony.d".to_owned(), "/usr/etc/chrony.d".to_owned()]));
    assert_eq!(comment_sources("  pool a\npoolside x\n# server b\nserver c"), "#lgp-off:   pool a\npoolside x\n# server b\n#lgp-off: server c");
    assert_eq!(uncomment(&comment_sources(ROCKY_CHRONY)), ROCKY_CHRONY);
}
