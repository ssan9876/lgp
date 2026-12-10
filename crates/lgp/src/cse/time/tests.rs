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

const SITE_SRV: &str = "_ldap._tcp.Default-First-Site-Name._sites.dc._msdcs.corp.example.com";
const DOMAIN_SRV: &str = "_ldap._tcp.dc._msdcs.corp.example.com";

/// [`TimeSync`] with DNS answers from a table; a name it does not have has no records.
struct FakeDns(Vec<(&'static str, Vec<&'static str>)>);

impl Cse for FakeDns {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        "Time Servers"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        apply(ctx, &|name| {
            if self.0.iter().any(|(n, _)| *n == "fail") {
                bail!("connection refused");
            }
            Ok(self.0.iter().find(|(n, _)| *n == name).map(|(_, v)| v.iter().map(|s| s.to_string()).collect()).unwrap_or_default())
        })
    }
}

fn no_dns() -> FakeDns {
    FakeDns(Vec::new())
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

/// AC1: chrony with a sourcedir gets a sources file and a reload; the
/// distribution's pool stays when asked to; unset removes it and reloads again.
#[test]
fn chrony_sources_file_with_the_distribution_servers_kept() {
    let mut h = debian_chrony();
    these_servers(&mut h, true);
    let r = h.run(&no_dns());
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    let f = h.file("/etc/chrony/sources.d/lgp.sources").unwrap();
    assert!(f.ends_with("server ntp1.corp.example.com iburst\nserver 10.0.0.5 iburst\n"), "{f}");
    assert_eq!(h.file("/etc/chrony/chrony.conf").unwrap(), DEBIAN_CHRONY, "the pool stays");
    assert!(h.fake.ran("chronyc reload sources"));
    assert!(!h.fake.ran("systemctl try-restart"), "{:?}", h.fake.commands());

    let n = h.fake.commands().len();
    assert!(h.run(&no_dns()).changes.is_empty(), "nothing to do the second time");
    assert!(!h.fake.commands()[n..].iter().any(|c| c.starts_with("chronyc")));

    h.clear();
    h.run(&no_dns());
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").is_none());
    assert_eq!(h.fake.commands().iter().filter(|c| *c == "chronyc reload sources").count(), 2);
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
    let r = h.run(&no_dns());
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    let conf = h.file("/etc/chrony/chrony.conf").unwrap();
    assert!(conf.contains("\n#lgp-off: pool 2.debian.pool.ntp.org iburst\n"), "{conf}");
    assert!(conf.contains("\nsourcedir /etc/chrony/sources.d\n"));
    assert_eq!(h.file("/etc/chrony/sources.d/ubuntu-ntp-pools.sources").unwrap(), "# Ubuntu's pools\n#lgp-off: pool ntp.ubuntu.com iburst maxsources 4\n");
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").unwrap().contains("server 10.0.0.5 iburst\n"));
    assert!(h.fake.ran("systemctl try-restart chrony"));
    assert!(!h.fake.ran("chronyc"), "a restart reads the sources too");

    // A refresh builds the copies from the originals again: nothing changes.
    assert!(h.run(&no_dns()).changes.is_empty());

    h.clear();
    h.run(&no_dns());
    assert_eq!(h.file("/etc/chrony/chrony.conf").unwrap(), DEBIAN_CHRONY);
    assert_eq!(h.file("/etc/chrony/sources.d/ubuntu-ntp-pools.sources").unwrap(), vendor);
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").is_none());
    assert_eq!(h.fake.commands().iter().filter(|c| *c == "systemctl try-restart chrony").count(), 2);
}

/// AC2, AC3 (RHEL): "Domain controllers" from the site's SRV records; chrony.conf
/// has no include lgp can use, so the servers are appended to it and the pool
/// commented out; revert restores it byte for byte.
#[test]
fn chrony_without_an_include_gets_the_site_dcs_in_its_configuration() {
    let mut h = rocky_chrony();
    h.enable("TimeServers", &[]);
    let dns = FakeDns(vec![(SITE_SRV, vec!["dc2.corp.example.com", "dc1.corp.example.com"]), (DOMAIN_SRV, vec!["dc9.corp.example.com"])]);
    let r = h.run(&dns);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    let conf = h.file("/etc/chrony.conf").unwrap();
    assert!(
        conf.starts_with(
            "# Use public servers from the pool.ntp.org project.\n#lgp-off: pool 2.rocky.pool.ntp.org iburst\n#lgp-off: server ntp.example.net iburst\n"
        ),
        "{conf}"
    );
    assert!(
        conf.ends_with(
            "makestep 1.0 3\n\n# Time servers set by Linux Group Policy (lgp):\nserver dc2.corp.example.com iburst\nserver dc1.corp.example.com iburst\n"
        ),
        "{conf}"
    );
    assert!(!conf.contains("dc9"), "the site's DCs come first");
    assert!(h.fake.ran("systemctl try-restart chronyd"));
    assert!(h.file("/run/chrony-dhcp/lgp.sources").is_none(), "DHCP's run-time sourcedir is not lgp's");

    h.clear();
    h.run(&dns);
    assert_eq!(h.file("/etc/chrony.conf").unwrap(), ROCKY_CHRONY, "byte for byte");
    assert!(h.state.files.is_empty());
    assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
}

/// A lost backup: the managed copy is rebuilt from itself, and does not grow.
#[test]
fn a_lost_backup_does_not_grow_chrony_conf() {
    let mut h = rocky_chrony();
    these_servers(&mut h, false);
    h.run(&no_dns());
    let once = h.file("/etc/chrony.conf").unwrap();
    let backup = h.state.files["/etc/chrony.conf"].backup.clone().unwrap();
    std::fs::remove_file(h.sys.path(backup)).unwrap();
    let r = h.run(&no_dns());
    assert!(r.changes.is_empty(), "{:?}", r.changes);
    assert_eq!(h.file("/etc/chrony.conf").unwrap(), once);
}

/// RHEL with the distribution's servers kept: only the servers are appended.
#[test]
fn chrony_keeps_the_pool_when_asked_to() {
    let mut h = rocky_chrony();
    these_servers(&mut h, true);
    h.run(&no_dns());
    let conf = h.file("/etc/chrony.conf").unwrap();
    assert!(conf.starts_with(ROCKY_CHRONY), "{conf}");
    assert!(conf.ends_with("\nserver ntp1.corp.example.com iburst\nserver 10.0.0.5 iburst\n"));
}

/// A confdir and no sourcedir: the servers go to the confdir, which needs a restart.
#[test]
fn chrony_confdir_without_a_sourcedir() {
    let mut h = Harness::new();
    install(&h.sys, "chronyd");
    let conf = "confdir /etc/chrony/conf.d\npool 2.debian.pool.ntp.org iburst\n";
    h.put("/etc/chrony/chrony.conf", conf);
    these_servers(&mut h, true);
    h.run(&no_dns());
    assert!(h.file("/etc/chrony/conf.d/lgp.conf").unwrap().ends_with("server 10.0.0.5 iburst\n"));
    assert_eq!(h.file("/etc/chrony/chrony.conf").unwrap(), conf);
    assert!(h.fake.ran("systemctl try-restart chrony"));
    h.clear();
    h.run(&no_dns());
    assert!(h.file("/etc/chrony/conf.d/lgp.conf").is_none());
    assert!(!h.sys.exists("/etc/chrony/conf.d"), "lgp made the folder");
}

/// AC1: systemd-timesyncd (Ubuntu 24.04 server) gets a drop-in and a restart.
#[test]
fn timesyncd_drop_in() {
    let mut h = timesyncd();
    these_servers(&mut h, false);
    let r = h.run(&no_dns());
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    let f = h.file(TIMESYNCD_DROPIN).unwrap();
    assert!(f.ends_with("[Time]\nNTP=ntp1.corp.example.com 10.0.0.5\nFallbackNTP=\n"), "{f}");
    assert!(h.fake.ran("systemctl try-restart systemd-timesyncd"));

    these_servers(&mut h, true);
    h.run(&no_dns());
    assert!(h.file(TIMESYNCD_DROPIN).unwrap().ends_with("NTP=ntp1.corp.example.com 10.0.0.5\n"), "no FallbackNTP= with the distribution's servers kept");

    h.clear();
    h.run(&no_dns());
    assert!(h.file(TIMESYNCD_DROPIN).is_none());
    assert!(!h.sys.exists("/etc/systemd/timesyncd.conf.d"));
    assert_eq!(h.fake.commands().iter().filter(|c| *c == "systemctl try-restart systemd-timesyncd").count(), 3);
}

/// Both installed: the one that runs.
#[test]
fn both_installed_uses_the_one_that_runs() {
    let mut h = debian_chrony();
    h.put("/usr/lib/systemd/systemd-timesyncd", "");
    h.fake.respond("systemctl is-active --quiet chrony", 3, "");
    these_servers(&mut h, true);
    h.run(&no_dns());
    assert!(h.file(TIMESYNCD_DROPIN).is_some());
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").is_none());

    // chrony started: the files move to chrony.
    h.fake.respond("systemctl is-active --quiet chrony", 0, "");
    h.run(&no_dns());
    assert!(h.file(TIMESYNCD_DROPIN).is_none());
    assert!(h.file("/etc/chrony/sources.d/lgp.sources").is_some());
    assert!(h.fake.ran("chronyc reload sources"));
}

/// AC2: no site records: the domain's DCs; the native W32Time NT5DS gives the same.
#[test]
fn domain_controllers_fall_back_to_the_domain_and_w32time_nt5ds_matches() {
    let dns = FakeDns(vec![(DOMAIN_SRV, vec!["dc1.corp.example.com", "dc2.corp.example.com"])]);
    let mut linux = timesyncd();
    linux.enable("TimeServers", &[("Source", Val::Str("dcs"))]);
    linux.run(&dns);
    let want = linux.file(TIMESYNCD_DROPIN).unwrap();
    assert!(want.contains("\nNTP=dc1.corp.example.com dc2.corp.example.com\nFallbackNTP=\n"), "{want}");

    for kind in ["NT5DS", "AllSync"] {
        let mut windows = timesyncd();
        w32time(&mut windows, kind, Some("time.windows.com,0x9"));
        windows.run(&dns);
        assert_eq!(windows.file(TIMESYNCD_DROPIN).unwrap(), want, "{kind}");
    }
}

/// AC2: `Type=NTP` uses NtpServer without the flags; TimeServers wins over
/// W32Time; Disabled leaves the time alone even with W32Time set; NoSync too.
#[test]
fn w32time_ntp_servers_and_precedence() {
    let mut h = timesyncd();
    w32time(&mut h, "NTP", Some("t1,0x9 t2,0x1"));
    h.run(&no_dns());
    assert!(h.file(TIMESYNCD_DROPIN).unwrap().contains("\nNTP=t1 t2\n"));

    these_servers(&mut h, false);
    h.run(&no_dns());
    assert!(h.file(TIMESYNCD_DROPIN).unwrap().contains("\nNTP=ntp1.corp.example.com 10.0.0.5\n"), "TimeServers wins");

    h.disable("TimeServers");
    h.run(&no_dns());
    assert!(h.file(TIMESYNCD_DROPIN).is_none(), "Disabled: left alone");

    h.clear();
    w32time(&mut h, "NoSync", Some("t1,0x9"));
    h.run(&no_dns());
    assert!(h.file(TIMESYNCD_DROPIN).is_none());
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

/// DNS down: the DCs found before are used; never found: nothing changes.
#[test]
fn dns_failure_keeps_the_last_domain_controllers() {
    let mut h = timesyncd();
    h.enable("TimeServers", &[]);
    let r = h.run(&FakeDns(vec![("fail", vec![])]));
    assert!(h.file(TIMESYNCD_DROPIN).is_none());
    assert!(r.warnings[0].contains("connection refused") && r.warnings[0].contains("left as they are"), "{:?}", r.warnings);

    h.run(&FakeDns(vec![(DOMAIN_SRV, vec!["dc1.corp.example.com"])]));
    let r = h.run(&FakeDns(vec![("fail", vec![])]));
    assert!(r.warnings[0].contains("using those found before, dc1.corp.example.com"), "{:?}", r.warnings);
    assert!(h.file(TIMESYNCD_DROPIN).unwrap().contains("\nNTP=dc1.corp.example.com\n"));
    assert!(r.changes.is_empty());
}

/// Neither daemon: a warning, nothing written; invalid names are ignored.
#[test]
fn no_time_service_and_invalid_servers() {
    let mut h = Harness::new();
    these_servers(&mut h, false);
    let r = h.run(&no_dns());
    assert_eq!(r.status, CseStatus::Ok);
    assert_eq!(r.warnings, ["neither chrony nor systemd-timesyncd is installed: time servers not set"]);
    assert!(h.fake.commands().iter().all(|c| c.starts_with("systemctl is-active")), "{:?}", h.fake.commands());
    assert!(h.state.files.is_empty());

    let mut h = timesyncd();
    h.enable("TimeServers", &[("Source", Val::Str("list")), ("Servers", Val::List(&["-oops", "a b", "ok.example.com", "OK.example.com"]))]);
    let r = h.run(&no_dns());
    assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
    assert!(h.file(TIMESYNCD_DROPIN).unwrap().contains("\nNTP=ok.example.com\n"));
}

/// AC8: `lgp leave` (the engine's revert_all) reverts the time servers, the
/// automatic updates and the journal, and leaves no records.
#[test]
fn leave_reverts_the_three_system_policies() {
    use crate::config::LOCAL_POLICY_DIR;
    use crate::cse::{journald::JOURNALD_DROPIN, updates::APT_CONF};
    use crate::engine::Engine;
    use crate::source::Principal;
    use crate::state::State;
    use lgp_core::defs::Definitions;
    use lgp_core::gpo::Scope;
    use lgp_core::regpol;

    let (_d, sys, fake) = crate::sys::testing::sys();
    let put = |p: &str, s: &str| {
        std::fs::create_dir_all(sys.path(p).parent().unwrap()).unwrap();
        std::fs::write(sys.path(p), s).unwrap();
    };
    put("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=24.04\n");
    put("/usr/lib/systemd/systemd-timesyncd", "");
    fake.respond("dpkg-query -W -f=${Status} unattended-upgrades", 0, "install ok installed");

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
    put(&format!("{LOCAL_POLICY_DIR}/Machine/Registry.pol"), "");
    std::fs::write(sys.path(format!("{LOCAL_POLICY_DIR}/Machine/Registry.pol")), regpol::write(&entries)).unwrap();

    let engine = Engine::new(&sys, None);
    engine.refresh(None, &Principal::Machine, None, vec![]).unwrap();
    for f in [TIMESYNCD_DROPIN, APT_CONF, JOURNALD_DROPIN] {
        assert!(sys.exists(f), "{f}");
    }

    let results = engine.revert_all(Scope::Machine, None).unwrap();
    for id in ["time", "updates", "journald"] {
        let r = results.iter().find(|r| r.id == id).unwrap();
        assert_eq!(r.status, CseStatus::Ok, "{id}: {:?}", r.detail);
    }
    for f in [TIMESYNCD_DROPIN, APT_CONF, JOURNALD_DROPIN] {
        assert!(!sys.exists(f), "{f}");
    }
    let st = State::load(&sys).unwrap();
    assert!(st.files.keys().all(|f| !f.contains("lgp.conf") && !f.contains("lgp-unattended")), "{:?}", st.files);
    for id in ["time", "updates", "journald"] {
        assert!(st.cse.get(id).is_none_or(|v| !crate::state::holds_records(v)), "{id}: {:?}", st.cse.get(id));
    }
    assert!(fake.ran("systemctl restart systemd-journald"));
}

#[test]
fn chrony_directives() {
    assert_eq!(chrony_dirs(DEBIAN_CHRONY), (Some("/etc/chrony/sources.d".into()), Some("/etc/chrony/conf.d".into())));
    assert_eq!(chrony_dirs(ROCKY_CHRONY), (None, None));
    assert_eq!(comment_sources("  pool a\npoolside x\n# server b\nserver c"), "#lgp-off:   pool a\npoolside x\n# server b\n#lgp-off: server c");
    assert_eq!(uncomment(&comment_sources(ROCKY_CHRONY)), ROCKY_CHRONY);
}
