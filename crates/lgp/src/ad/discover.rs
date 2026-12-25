//! Domain controller and site discovery via `adcli info`, which does the same
//! DNS SRV lookup + CLDAP "netlogon ping" Windows uses (DsGetDcName).

use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainInfo {
    pub domain_name: String,
    pub domain_short: String,
    pub domain_controller: String,
    /// The site of `domain_controller`.
    pub domain_controller_site: Option<String>,
    /// Every domain controller adcli found (`domain-controllers`), in its order.
    pub domain_controllers: Vec<String>,
    pub computer_site: Option<String>,
}

/// The connect timeout, from lgp's network timeout (`network_timeout_secs`,
/// 20 by default): a quarter of it, 2 to 10 seconds, so that two silent
/// domain controllers still leave time for a third within `adcli info`'s 30
/// seconds. It bounds two things: adcli's discovery, which waits that long
/// for each domain controller (libldap's `NETWORK_TIMEOUT`, which `adcli` has
/// no option for; see [`adcli`]), and lgp's own check of a domain
/// controller's LDAP port ([`ldap_port_accepts`]). It does not bound adcli's
/// connection to a domain controller named with `--domain-controller`.
/// Without it a domain controller that answers nothing (stopped behind a
/// router, a firewall that drops) holds adcli's discovery for the kernel's
/// SYN retries, about two minutes, before it tries the next one (docs/LAB.md
/// "Several domain controllers", row M3b).
pub fn connect_timeout_secs(network_timeout_secs: u64) -> u64 {
    (network_timeout_secs / 4).clamp(2, 10)
}

/// `adcli <verb>` with `LDAPNETWORK_TIMEOUT` at [`connect_timeout_secs`] of
/// `network_timeout_secs`. `adcli info`, `adcli join` and `adcli
/// delete-computer` are all built here, and a test fails on an adcli command
/// built anywhere else.
///
/// What it bounds is adcli's discovery (no `--domain-controller`): a domain
/// controller that drops packets costs it the connect timeout before it tries
/// the next, not the kernel's SYN retries, about two minutes (docs/LAB.md
/// "Several domain controllers", rows M3b and M5b). A silent site domain
/// controller costs it twice: before using one outside the site, adcli asks
/// the site's again. It does not bound a connection to a domain controller
/// named with `--domain-controller`: adcli 0.9.2 connects to that one with a
/// plain blocking `connect()` (`connect_to_address`), measured at 140 s with
/// the variable set (on Ubuntu 26.04). Before naming one, lgp checks its LDAP
/// port itself ([`ldap_port_accepts`]), and only the command's own time limit
/// bounds the rest.
pub fn adcli(verb: &str, network_timeout_secs: u64) -> Cmd {
    Cmd::new("adcli").arg(verb).env("LDAPNETWORK_TIMEOUT", connect_timeout_secs(network_timeout_secs).to_string())
}

/// The LDAP port, which adcli connects to.
const LDAP_PORT: u16 = 389;

/// Whether domain controller `dc` accepts a TCP connection on its LDAP port
/// within [`connect_timeout_secs`] of `network_timeout_secs`, the name lookup
/// included: checked before adcli is given `--domain-controller=<dc>`, which
/// adcli connects to without a bound of its own ([`adcli`]). A domain
/// controller that answered `adcli info` (whose ping is LDAP over TCP, as
/// measured on Ubuntu 26.04 with adcli 0.9.2) and then stopped answering
/// fails here in seconds instead of holding adcli to its time limit. One that
/// accepts the connection and then stalls passes; the caller's time limit is
/// all that bounds it.
#[cfg(not(test))]
pub fn ldap_port_accepts(dc: &str, network_timeout_secs: u64) -> Result<()> {
    tcp_accepts(dc, LDAP_PORT, connect_timeout_secs(network_timeout_secs))
}

/// [`ldap_port_accepts`] in tests: what [`port_check`] says, so that
/// no test connects to anything.
#[cfg(test)]
pub fn ldap_port_accepts(dc: &str, network_timeout_secs: u64) -> Result<()> {
    port_check::answer(dc, connect_timeout_secs(network_timeout_secs))
}

/// The error of [`ldap_port_accepts`].
fn port_refused(host: &str, port: u16, why: &str) -> anyhow::Error {
    anyhow::anyhow!("{host} does not accept a connection on port {port} now ({why})")
}

/// A TCP connection to `host`:`port` within `secs` in all, the name lookup
/// (on a thread of its own, which may outlive the wait) included.
fn tcp_accepts(host: &str, port: u16, secs: u64) -> Result<()> {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(secs);
    let (tx, rx) = std::sync::mpsc::channel();
    let name = host.to_owned();
    std::thread::spawn(move || {
        let _ = tx.send((name.as_str(), port).to_socket_addrs().map(Iterator::collect::<Vec<_>>));
    });
    let addrs = match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(e)) => return Err(port_refused(host, port, &format!("cannot resolve it: {e}"))),
        Err(_) => return Err(port_refused(host, port, &format!("its name did not resolve within {secs} s"))),
    };
    let mut last = String::from("its name resolved to no address");
    for addr in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, left) {
            Ok(_) => return Ok(()),
            Err(e) => last = format!("{addr}: {e}"),
        }
    }
    if Instant::now() >= deadline {
        last = format!("no answer within {secs} s; {last}");
    }
    Err(port_refused(host, port, &last))
}

/// What [`ldap_port_accepts`] answers in tests: a domain controller set as
/// dropping TCP by this thread's test fails; any other is reachable. Each
/// check is recorded.
#[cfg(test)]
pub mod port_check {
    use std::cell::RefCell;

    type Drops = Box<dyn Fn(&str) -> bool>;

    thread_local! {
        static DROPS: RefCell<Option<Drops>> = const { RefCell::new(None) };
        static CHECKED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// Until the guard is dropped, in this thread, `drops(dc)` says whether
    /// `dc` drops TCP (a test may run on a thread another one used).
    #[must_use]
    pub fn set(drops: impl Fn(&str) -> bool + 'static) -> Guard {
        DROPS.with(|d| *d.borrow_mut() = Some(Box::new(drops)));
        take();
        Guard
    }

    pub struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            DROPS.with(|d| *d.borrow_mut() = None);
            take();
        }
    }

    /// The domain controllers checked in this thread since the last call, in order.
    pub fn take() -> Vec<String> {
        CHECKED.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    pub(super) fn answer(dc: &str, secs: u64) -> anyhow::Result<()> {
        CHECKED.with(|c| c.borrow_mut().push(dc.to_owned()));
        let dropped = DROPS.with(|d| d.borrow().as_ref().is_some_and(|f| f(dc)));
        if dropped {
            return Err(super::port_refused(dc, super::LDAP_PORT, &format!("no answer within {secs} s")));
        }
        Ok(())
    }
}

/// How long `adcli info` may take: time for three domain controllers that
/// answer nothing, at [`connect_timeout_secs`] each.
const INFO_SECS: u64 = 30;

/// `adcli info` for `domain`, given after `--` so that no name can be read as
/// one of adcli's options, within [`INFO_SECS`]; adcli must report that
/// domain back.
pub fn adcli_info(sys: &Sys, domain: &str, dc: Option<&str>, network_timeout_secs: u64) -> Result<DomainInfo> {
    info_within(sys, domain, dc, network_timeout_secs, INFO_SECS)
}

/// How long the preferred domain controller has to answer `adcli info`: the
/// network timeout, as it is one domain controller, not the three
/// [`INFO_SECS`] leaves time for (at least the connect timeout, at most
/// [`INFO_SECS`]).
pub fn preferred_info_secs(network_timeout_secs: u64) -> u64 {
    network_timeout_secs.clamp(connect_timeout_secs(network_timeout_secs), INFO_SECS)
}

/// [`adcli_info`] of the preferred domain controller (`domain_controller` in
/// lgp.toml), within [`preferred_info_secs`]. A refresh, the change watch and
/// `lgp leave` try it first and fall back to discovery when it fails: a
/// preference, not a pin (docs/LAB.md "Several domain controllers", row M5c).
pub fn preferred_info(sys: &Sys, domain: &str, dc: &str, network_timeout_secs: u64) -> Result<DomainInfo> {
    info_within(sys, domain, Some(dc), network_timeout_secs, preferred_info_secs(network_timeout_secs))
}

/// The start of [`adcli_info`]'s hint, a line of its own.
const DNS_HINT: &str = "Check that this computer uses the domain's DNS servers";

/// `error` in one line, for a warning or a record about one domain controller:
/// every line, as ldapsearch gives the cause in its second ("additional info:
/// ..."), but the DNS hint of [`adcli_info`], which is about discovery.
pub fn one_line(error: &anyhow::Error) -> String {
    let text = format!("{error:#}");
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(DNS_HINT)).collect::<Vec<_>>().join("; ")
}

/// The warning when the preferred domain controller `dc` failed with `error`
/// (see [`one_line`]), and what was done `instead`.
pub fn preferred_dc_warning(dc: &str, error: &str, instead: &str) -> String {
    format!("the preferred domain controller {dc} (domain_controller in {}) did not answer ({error}); {instead}", crate::config::CONFIG_PATH)
}

fn info_within(sys: &Sys, domain: &str, dc: Option<&str>, network_timeout_secs: u64, limit_secs: u64) -> Result<DomainInfo> {
    let mut cmd = adcli("info", network_timeout_secs).timeout_secs(limit_secs);
    if let Some(dc) = dc {
        cmd = cmd.arg(format!("--domain-controller={dc}"));
    }
    let out = sys.query(cmd.args(["--", domain]))?;
    if !out.ok() {
        bail!(
            "cannot find a domain controller for {domain}: {}\n\
             {DNS_HINT} (the _ldap._tcp.dc._msdcs.{domain} SRV record must resolve).",
            out.error_text()
        );
    }
    let info = parse_info(&out.stdout);
    if info.domain_controller.is_empty() {
        bail!("adcli info returned no domain controller for {domain}");
    }
    if !info.domain_name.trim_end_matches('.').eq_ignore_ascii_case(domain.trim_end_matches('.')) {
        bail!("adcli info for {domain} answered for the domain {:?} (domain controller {})", info.domain_name, info.domain_controller);
    }
    Ok(info)
}

pub fn parse_info(text: &str) -> DomainInfo {
    let mut info = DomainInfo::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().to_owned();
        match k.trim() {
            "domain-name" => info.domain_name = v,
            "domain-short" => info.domain_short = v,
            "domain-controller" => info.domain_controller = v,
            "domain-controller-site" if !v.is_empty() => info.domain_controller_site = Some(v),
            "domain-controllers" => info.domain_controllers = v.split_whitespace().map(str::to_owned).collect(),
            "computer-site" if !v.is_empty() => info.computer_site = Some(v),
            _ => {}
        }
    }
    if info.computer_site.is_none() {
        info.computer_site = info.domain_controller_site.clone();
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adcli_info() {
        let t = "[domain]\ndomain-name = corp.example.com\ndomain-short = CORP\ndomain-forest = corp.example.com\n\
                 domain-controller = dc1.corp.example.com\ndomain-controller-site = HQ\ndomain-controller-flags = gc ldap ds kdc\n\
                 domain-controller-usable = yes\ndomain-controllers = dc1.corp.example.com dc2.corp.example.com\n\
                 [computer]\ncomputer-site = Branch\n";
        let i = parse_info(t);
        assert_eq!(i.domain_controller, "dc1.corp.example.com");
        assert_eq!(i.domain_controller_site.as_deref(), Some("HQ"));
        assert_eq!(i.domain_controllers, ["dc1.corp.example.com", "dc2.corp.example.com"]);
        assert_eq!(i.domain_short, "CORP");
        assert_eq!(i.computer_site.as_deref(), Some("Branch"));
        assert_eq!(parse_info("domain-controller = dc\ndomain-controller-site = HQ").computer_site.as_deref(), Some("HQ"));
    }

    /// Row M3b of the multi-DC lab: `adcli info` gets a short connect timeout
    /// from lgp's network timeout, so a site's domain controller that answers
    /// nothing does not hold the discovery past its own 30 seconds; also with
    /// a domain controller named.
    #[test]
    fn discovery_bounds_each_connection() {
        assert_eq!([1, 8, 20, 40, 300].map(connect_timeout_secs), [2, 2, 5, 10, 10]);
        for (dc, net, connect) in [(None, 20, "5"), (Some("dc2.corp.example.com"), 40, "10")] {
            let (_d, sys, fake) = crate::sys::testing::sys();
            fake.respond("adcli info", 0, "domain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n");
            assert_eq!(adcli_info(&sys, "corp.example.com", dc, net).unwrap().domain_controller, "dc1.corp.example.com");
            let ran = fake.cmds_of("adcli info");
            assert_eq!(ran.len(), 1);
            assert!(ran[0].env.iter().any(|(k, v)| k == "LDAPNETWORK_TIMEOUT" && v == connect), "{:?}", ran[0].env);
            assert!(ran[0].timeout.is_some_and(|t| t.as_secs() >= 3 * 10), "time for three domain controllers");
        }
    }

    /// lgp's own check of a port, on this computer's loopback: a listening
    /// port accepts; a closed one, and a name that does not resolve, fail
    /// within the limit and say why.
    #[test]
    fn the_port_check_connects_within_its_limit() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap().port();
        assert!(tcp_accepts("127.0.0.1", open, 2).is_ok());
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let started = std::time::Instant::now();
        let err = format!("{:#}", tcp_accepts("127.0.0.1", closed, 2).unwrap_err());
        assert!(err.starts_with(&format!("127.0.0.1 does not accept a connection on port {closed} now (127.0.0.1:{closed}: ")), "{err}");
        let err = format!("{:#}", tcp_accepts("no-such-host.invalid", 389, 2).unwrap_err());
        assert!(err.starts_with("no-such-host.invalid does not accept a connection on port 389 now ("), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    }

    /// The preferred domain controller is one domain controller: it must
    /// answer within the network timeout, not `adcli info`'s 30 seconds.
    #[test]
    fn the_preferred_domain_controller_answers_within_the_network_timeout() {
        assert_eq!([1, 8, 20, 40, 300].map(preferred_info_secs), [2, 8, 20, 30, 30]);
        let (_d, sys, fake) = crate::sys::testing::sys();
        fake.respond("adcli info", 0, "domain-name = corp.example.com\ndomain-controller = dc2.corp.example.com\n");
        assert!(preferred_info(&sys, "corp.example.com", "dc2.corp.example.com", 20).is_ok());
        let ran = fake.cmds_of("adcli info");
        assert_eq!(ran[0].display(), "adcli info --domain-controller=dc2.corp.example.com -- corp.example.com");
        assert_eq!(ran[0].timeout, Some(std::time::Duration::from_secs(20)));
        let warning =
            preferred_dc_warning("dc2.corp.example.com", &one_line(&anyhow::anyhow!("cannot find a domain controller: x\n{DNS_HINT} (y)")), "reading from dc1");
        assert_eq!(
            warning,
            "the preferred domain controller dc2.corp.example.com (domain_controller in /etc/lgp/lgp.toml) did not answer \
             (cannot find a domain controller: x); reading from dc1"
        );
    }

    /// A domain name from AD (a GPO link names its domain) is never read as
    /// an option of adcli, and adcli must answer for the domain asked.
    #[test]
    fn the_domain_is_no_option_and_must_be_answered_for() {
        let (_d, sys, fake) = crate::sys::testing::sys();
        fake.respond("adcli info", 0, "domain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n");
        let err = adcli_info(&sys, "--domain-controller=evil.example.net", None, 20).unwrap_err();
        assert_eq!(fake.commands(), ["adcli info -- --domain-controller=evil.example.net"]);
        assert!(format!("{err:#}").contains("answered for the domain \"corp.example.com\""), "{err:#}");
        assert!(adcli_info(&sys, "CORP.example.com.", None, 20).is_ok(), "case and a final dot");
        fake.respond("adcli info", 0, "domain-controller = dc1.corp.example.com\n");
        assert!(adcli_info(&sys, "corp.example.com", None, 20).is_err(), "no domain reported");
    }
}
