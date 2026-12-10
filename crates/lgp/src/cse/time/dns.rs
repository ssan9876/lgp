//! A small DNS client for the SRV records of domain controllers. A minimal
//! install may have neither `dig` nor `host` (Rocky does not install
//! bind-utils), so lgp asks the name servers of `/etc/resolv.conf` itself:
//! over UDP, and again over TCP when the answer is truncated.

use crate::sys::Sys;
use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(3);
const SRV: u16 = 33;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub target: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Records(Vec<Srv>),
    Truncated,
}

/// The targets of the SRV records of `name`, best first (see [`targets`]); none
/// when the name does not exist.
pub fn lookup_srv(sys: &Sys, name: &str) -> Result<Vec<String>> {
    let conf = sys.read_string_opt("/etc/resolv.conf")?.unwrap_or_default();
    let mut servers = nameservers(&conf);
    if servers.is_empty() {
        servers.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let id = query_id();
    let q = query(name, id)?;
    let mut errors = Vec::new();
    for ns in servers {
        match ask(SocketAddr::new(ns, 53), &q, id) {
            Ok(records) => return Ok(targets(records)),
            Err(e) => errors.push(format!("{ns}: {e:#}")),
        }
    }
    bail!("cannot look up {name}: {}", errors.join("; "))
}

/// Host names by priority (lowest first), then weight (highest first), each once.
pub fn targets(mut records: Vec<Srv>) -> Vec<String> {
    records.sort_by(|a, b| a.priority.cmp(&b.priority).then(b.weight.cmp(&a.weight)).then(a.target.cmp(&b.target)));
    let mut out: Vec<String> = Vec::new();
    for r in records {
        let t = r.target.trim_end_matches('.').to_ascii_lowercase();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// The `nameserver` addresses of a resolv.conf.
pub fn nameservers(resolv_conf: &str) -> Vec<IpAddr> {
    resolv_conf
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            if w.next()? != "nameserver" {
                return None;
            }
            w.next()?.split('%').next()?.parse().ok()
        })
        .collect()
}

fn query_id() -> u16 {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    (nanos ^ (nanos >> 16) ^ std::process::id()) as u16
}

/// A recursive query for the SRV records of `name`.
pub fn query(name: &str, id: u16) -> Result<Vec<u8>> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        bail!("invalid DNS name {name:?}");
    }
    let mut q = Vec::with_capacity(name.len() + 18);
    q.extend_from_slice(&id.to_be_bytes());
    // Recursion desired; one question.
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS name {name:?}");
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&SRV.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Ok(q)
}

fn ask(addr: SocketAddr, q: &[u8], id: u16) -> Result<Vec<Srv>> {
    let local: SocketAddr = if addr.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let sock = UdpSocket::bind(local)?;
    sock.set_read_timeout(Some(TIMEOUT))?;
    sock.connect(addr)?;
    sock.send(q)?;
    let mut buf = vec![0u8; 4096];
    let n = sock.recv(&mut buf).context("no answer")?;
    match parse(&buf[..n], id)? {
        Answer::Records(r) => Ok(r),
        Answer::Truncated => ask_tcp(addr, q, id),
    }
}

fn ask_tcp(addr: SocketAddr, q: &[u8], id: u16) -> Result<Vec<Srv>> {
    let mut s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(q);
    s.write_all(&msg)?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len)?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut buf)?;
    match parse(&buf, id)? {
        Answer::Records(r) => Ok(r),
        Answer::Truncated => bail!("truncated answer over TCP"),
    }
}

/// Reads an answer to [`query`] with the same `id`. A name that does not exist
/// (NXDOMAIN) has no records.
pub fn parse(buf: &[u8], id: u16) -> Result<Answer> {
    let u16_at = |p: usize| -> Result<u16> { buf.get(p..p + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).context("short DNS answer") };
    if u16_at(0)? != id {
        bail!("DNS answer to another question");
    }
    let flags = u16_at(2)?;
    if flags & 0x8000 == 0 {
        bail!("not a DNS answer");
    }
    if flags & 0x0200 != 0 {
        return Ok(Answer::Truncated);
    }
    match flags & 0x000f {
        0 => {}
        3 => return Ok(Answer::Records(Vec::new())),
        rcode => bail!("DNS error (rcode {rcode})"),
    }
    let (questions, answers) = (u16_at(4)?, u16_at(6)?);
    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_name(buf, pos)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..answers {
        pos = skip_name(buf, pos)?;
        let kind = u16_at(pos)?;
        let len = usize::from(u16_at(pos + 8)?);
        let data = pos + 10;
        if data + len > buf.len() {
            bail!("short DNS answer");
        }
        if kind == SRV && len >= 7 {
            out.push(Srv { priority: u16_at(data)?, weight: u16_at(data + 2)?, target: read_name(buf, data + 6)? });
        }
        pos = data + len;
    }
    Ok(Answer::Records(out))
}

fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        match *buf.get(pos).context("short DNS answer")? {
            0 => return Ok(pos + 1),
            l if l & 0xc0 == 0xc0 => return Ok(pos + 2),
            l => pos += 1 + usize::from(l),
        }
    }
}

/// A name, following compression pointers (at most 128 steps, so a loop ends).
fn read_name(buf: &[u8], mut pos: usize) -> Result<String> {
    let mut labels = Vec::new();
    for _ in 0..128 {
        let len = *buf.get(pos).context("short DNS answer")?;
        if len == 0 {
            return Ok(labels.join("."));
        }
        if len & 0xc0 == 0xc0 {
            let low = *buf.get(pos + 1).context("short DNS answer")?;
            pos = (usize::from(len & 0x3f) << 8) | usize::from(low);
            continue;
        }
        let label = buf.get(pos + 1..pos + 1 + usize::from(len)).context("short DNS answer")?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        pos += 1 + usize::from(len);
    }
    bail!("DNS name too long, or a loop")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer as a DNS server sends it: the question, then two SRV records
    /// whose targets point back into the question's name.
    fn answer(id: u16, flags: u16) -> Vec<u8> {
        let mut a = query("_ldap._tcp.dc._msdcs.corp.example.com", id).unwrap();
        a[2..4].copy_from_slice(&flags.to_be_bytes());
        a[6..8].copy_from_slice(&2u16.to_be_bytes());
        // "corp" starts at 12 + 6 (_ldap) + 5 (_tcp) + 3 (dc) + 7 (_msdcs) = 33.
        for (prio, weight, host) in [(10u16, 100u16, "dc2"), (0, 100, "dc1")] {
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&prio.to_be_bytes());
            rdata.extend_from_slice(&weight.to_be_bytes());
            rdata.extend_from_slice(&389u16.to_be_bytes());
            rdata.push(host.len() as u8);
            rdata.extend_from_slice(host.as_bytes());
            rdata.extend_from_slice(&[0xc0, 33]);
            a.extend_from_slice(&[0xc0, 12, 0, 33, 0, 1, 0, 0, 2, 0x58]);
            a.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            a.extend_from_slice(&rdata);
        }
        a
    }

    #[test]
    fn reads_srv_answers_with_compressed_names() {
        let a = answer(0x1234, 0x8180);
        let Answer::Records(r) = parse(&a, 0x1234).unwrap() else { panic!("truncated") };
        assert_eq!(r.len(), 2);
        assert_eq!(r[0], Srv { priority: 10, weight: 100, target: "dc2.corp.example.com".into() });
        assert_eq!(targets(r), ["dc1.corp.example.com", "dc2.corp.example.com"]);
        assert!(parse(&a, 0x4321).is_err(), "another question's answer");
        assert_eq!(parse(&answer(7, 0x8380), 7).unwrap(), Answer::Truncated);
        assert_eq!(parse(&answer(7, 0x8183), 7).unwrap(), Answer::Records(Vec::new()), "NXDOMAIN");
        assert!(parse(&answer(7, 0x8182), 7).is_err(), "SERVFAIL");
        assert!(parse(&a[..a.len() - 3], 0x1234).is_err(), "cut short");
    }

    #[test]
    fn a_pointer_loop_is_an_error() {
        let mut a = answer(1, 0x8180);
        let at = a.len() - 2;
        a[at..].copy_from_slice(&[0xc0, at as u8]);
        assert!(parse(&a, 1).is_err());
    }

    #[test]
    fn builds_queries_and_reads_resolv_conf() {
        let q = query("_ldap._tcp.corp.example.com.", 0xabcd).unwrap();
        assert_eq!(&q[..4], &[0xab, 0xcd, 0x01, 0x00]);
        assert_eq!(&q[q.len() - 4..], &[0, 33, 0, 1]);
        assert!(query("a..b", 1).is_err());
        let ns = nameservers("# comment\nnameserver 127.0.0.53\noptions edns0\nnameserver fe80::1%eth0\nsearch corp.example.com\n");
        assert_eq!(ns, ["127.0.0.53".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]);
    }
}
