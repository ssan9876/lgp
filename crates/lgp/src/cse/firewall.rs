//! Firewall: an nftables table (`inet lgp`) filtering inbound traffic.

use super::{header, Cse, CseCtx, Outcome};
use crate::sys::Cmd;
use anyhow::Result;
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub struct Firewall;

#[derive(Default, Serialize, Deserialize)]
struct FwState {
    ruleset: Option<String>,
}

/// One allow rule: `443`, `8000-8100`, `5432 10.0.0.0/8`.
#[derive(Debug, PartialEq, Eq)]
pub struct Rule {
    pub ports: String,
    pub source: Option<(&'static str, String)>,
}

pub fn parse_rule(s: &str) -> Result<Rule, String> {
    let mut parts = s.split_whitespace();
    let ports = parts.next().ok_or("empty rule")?;
    let port = |p: &str| p.parse::<u16>().ok().filter(|n| *n > 0).ok_or(format!("invalid port {p:?}"));
    let ports = match ports.split_once('-') {
        Some((a, b)) => {
            let (a, b) = (port(a)?, port(b)?);
            if a > b {
                return Err(format!("invalid port range {ports}"));
            }
            format!("{a}-{b}")
        }
        None => port(ports)?.to_string(),
    };
    let source = match parts.next() {
        None => None,
        Some(net) => {
            let (addr, len) = net.split_once('/').unwrap_or((net, ""));
            let ip: IpAddr = addr.parse().map_err(|_| format!("invalid address {net:?}"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if !len.is_empty() && len.parse::<u8>().map_or(true, |l| l > max) {
                return Err(format!("invalid prefix length in {net:?}"));
            }
            Some((if ip.is_ipv4() { "ip" } else { "ip6" }, net.to_owned()))
        }
    };
    if parts.next().is_some() {
        return Err(format!("unexpected text in rule {s:?}"));
    }
    Ok(Rule { ports, source })
}

pub fn build_ruleset(default_accept: bool, allow_ping: bool, always_ssh: bool, tcp: &[Rule], udp: &[Rule]) -> String {
    let mut r = String::new();
    r.push_str(&header("#", "inbound firewall"));
    r.push_str("table inet lgp\ndelete table inet lgp\n");
    r.push_str("table inet lgp {\n\tchain input {\n");
    r.push_str(&format!("\t\ttype filter hook input priority 0; policy {};\n", if default_accept { "accept" } else { "drop" }));
    r.push_str("\t\tct state established,related accept\n\t\tct state invalid drop\n\t\tiifname \"lo\" accept\n");
    r.push_str("\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept\n");
    r.push_str("\t\tip6 saddr fe80::/10 udp sport 547 udp dport 546 accept\n");
    if allow_ping {
        r.push_str("\t\ticmp type echo-request accept\n\t\ticmpv6 type echo-request accept\n");
    }
    if always_ssh {
        r.push_str("\t\ttcp dport 22 accept\n");
    }
    for (proto, rules) in [("tcp", tcp), ("udp", udp)] {
        for rule in rules {
            match &rule.source {
                Some((fam, net)) => r.push_str(&format!("\t\t{fam} saddr {net} {proto} dport {} accept\n", rule.ports)),
                None => r.push_str(&format!("\t\t{proto} dport {} accept\n", rule.ports)),
            }
        }
    }
    r.push_str("\t}\n}\n");
    r
}

impl Cse for Firewall {
    fn id(&self) -> &'static str {
        "firewall"
    }
    fn name(&self) -> &'static str {
        "Firewall"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let s = ctx.settings;
        let mut st: FwState = ctx.state.cse_get(self.id())?;
        let p = s.policy("FirewallEnable");
        let sys = ctx.sys;
        let table_exists =
            |sys: &crate::sys::Sys| -> Result<bool> { Ok(sys.have("nft") && sys.query(Cmd::new("nft").args(["list", "table", "inet", "lgp"]))?.ok()) };

        if !p.enabled() {
            if st.ruleset.is_some() || table_exists(sys)? {
                if table_exists(sys)? {
                    sys.exec_ok(Cmd::new("nft").args(["delete", "table", "inet", "lgp"]))?;
                }
                ctx.changes.push("removed the lgp firewall table".into());
            }
            ctx.state.cse_set(self.id(), &FwState::default());
            return Ok(Outcome::Applied);
        }

        if !sys.have("nft") {
            ctx.distro.install_packages(sys, &["nftables".to_owned()])?;
            ctx.changes.push("installed nftables".into());
        }
        let rules = |id: &str, warnings: &mut Vec<String>| -> Vec<Rule> {
            let q = s.policy(id);
            if !q.enabled() {
                return Vec::new();
            }
            q.list("Rules")
                .into_iter()
                .filter_map(|line| match parse_rule(&line) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        warnings.push(format!("{id}: ignored {line:?}: {e}"));
                        None
                    }
                })
                .collect()
        };
        let tcp = rules("FirewallAllowTcp", &mut ctx.warnings);
        let udp = rules("FirewallAllowUdp", &mut ctx.warnings);
        // A value that is none of the items blocks, as the default does.
        let accept = match p.choice("DefaultInbound") {
            Ok(v) => v == "accept",
            Err(v) => {
                ctx.warnings.push(format!("unknown inbound default {v:?}: using \"drop\""));
                false
            }
        };
        let ruleset = build_ruleset(accept, p.bool("AllowPing"), p.bool("AlwaysAllowSsh"), &tcp, &udp);
        if st.ruleset.as_deref() == Some(ruleset.as_str()) && table_exists(sys)? {
            return Ok(Outcome::Applied);
        }
        sys.exec_ok(Cmd::new("nft").args(["-f", "-"]).stdin(ruleset.clone()))?;
        ctx.changes.push(format!("loaded firewall ruleset ({} TCP, {} UDP rules)", tcp.len(), udp.len()));
        st.ruleset = Some(ruleset);
        ctx.state.cse_set(self.id(), &st);
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;
    use crate::sys::testing::install;

    #[test]
    fn rules() {
        assert_eq!(parse_rule("443").unwrap(), Rule { ports: "443".into(), source: None });
        assert_eq!(parse_rule("8000-8100").unwrap().ports, "8000-8100");
        assert_eq!(parse_rule("5432 10.0.0.0/8").unwrap().source, Some(("ip", "10.0.0.0/8".into())));
        assert_eq!(parse_rule("22 2001:db8::/32").unwrap().source, Some(("ip6", "2001:db8::/32".into())));
        for bad in ["0", "70000", "9-1", "22 nothost", "22 10.0.0.0/33", "22 1.2.3.4 x", "22;drop"] {
            assert!(parse_rule(bad).is_err(), "{bad}");
        }
    }

    /// REV-enum-stored-1 (issue #193). AC2: an inbound default that is none of
    /// the items (here the wrong case) loads the default, drop, and warns
    /// naming it. AC5: a known default and none stored load as before.
    #[test]
    fn enum_reads_ac2_ac5_an_unknown_inbound_default_drops_with_a_warning() {
        for (stored, policy) in [(Some("Accept"), "drop"), (Some("accept"), "accept"), (Some("drop"), "drop"), (None, "drop")] {
            let mut h = Harness::new();
            install(&h.sys, "nft");
            match stored {
                Some(v) => h.enable("FirewallEnable", &[("DefaultInbound", Val::Str(v))]),
                None => h.enable("FirewallEnable", &[]),
            }
            h.fake.respond("nft list table inet lgp", 1, "");
            let r = h.run(&Firewall);
            assert_eq!(r.status, CseStatus::Ok, "{stored:?}: {:?}", r.detail);
            let loads = h.fake.cmds_of("nft -f -");
            let [load] = loads.as_slice() else { panic!("{stored:?}: one ruleset load: {loads:?}") };
            let ruleset = String::from_utf8(load.stdin.clone().unwrap()).unwrap();
            assert!(ruleset.contains(&format!("policy {policy};")), "{stored:?}: {ruleset}");
            if stored == Some("Accept") {
                assert_eq!(r.warnings, ["unknown inbound default \"Accept\": using \"drop\""], "AC2");
            } else {
                assert!(r.warnings.is_empty(), "AC5 {stored:?}: {:?}", r.warnings);
            }
        }
    }

    #[test]
    fn loads_once_and_removes() {
        let mut h = Harness::new();
        install(&h.sys, "nft");
        h.enable("FirewallEnable", &[("DefaultInbound", Val::Str("drop")), ("AllowPing", Val::Num(0)), ("AlwaysAllowSsh", Val::Num(1))]);
        h.enable("FirewallAllowTcp", &[("Rules", Val::List(&["443", "5432 10.0.0.0/8", "bogus"]))]);
        h.fake.respond("nft list table inet lgp", 1, "");
        let r = h.run(&Firewall);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert_eq!(r.warnings.len(), 1);
        assert!(h.fake.ran("nft -f -"));
        let rs = build_ruleset(false, false, true, &[parse_rule("443").unwrap(), parse_rule("5432 10.0.0.0/8").unwrap()], &[]);
        assert!(rs.contains("policy drop;"));
        assert!(rs.contains("\t\ttcp dport 22 accept\n\t\ttcp dport 443 accept\n\t\tip saddr 10.0.0.0/8 tcp dport 5432 accept\n"));
        assert!(!rs.contains("echo-request"));

        // Same ruleset and table present: no reload.
        h.fake.respond("nft list table inet lgp", 0, "table inet lgp {}");
        let n = h.fake.commands().iter().filter(|c| c.starts_with("nft -f")).count();
        h.run(&Firewall);
        assert_eq!(h.fake.commands().iter().filter(|c| c.starts_with("nft -f")).count(), n);

        h.clear();
        h.run(&Firewall);
        assert!(h.fake.ran("nft delete table inet lgp"));
    }
}
