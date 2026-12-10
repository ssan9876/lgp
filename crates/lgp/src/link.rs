//! Slow link detection: the speed of the link to the domain controller, read
//! once per online refresh, as Windows (Vista and later) takes it from the
//! network adapter instead of timing pings. ICMP is often filtered, and ping
//! times over SMB-signed links mislead.
//!
//! The interface that routes to the DC (`ip route get`) gives its speed in
//! `/sys/class/net/<dev>/speed`, or for Wi-Fi the `iw` "tx bitrate". A speed
//! that cannot be read (VPN and other virtual devices, a link that reports -1)
//! counts as fast, as Windows treats most VPN adapters. Everything goes through
//! [`Sys`], so tests use a fake runner and a fake `/sys` under the test root.

use crate::sys::{Cmd, Sys};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// "Configure Group Policy slow link detection": the default threshold.
pub const DEFAULT_THRESHOLD_KBPS: u32 = 500;

/// The link to the DC as the last online refresh found it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkInfo {
    /// The speed of the interface, kbit/s; `None` when it cannot be read.
    pub kbps: Option<u64>,
    pub slow: bool,
    /// Below this the link is slow; 0 turns detection off.
    pub threshold_kbps: u32,
    /// The interface that routes to the DC.
    pub device: Option<String>,
}

impl LinkInfo {
    /// Why the link is slow, for the report: a speed below the threshold, or
    /// mobile broadband that the computer's policy treats as slow.
    pub fn why_slow(&self) -> String {
        match self.kbps {
            Some(k) if k < u64::from(self.threshold_kbps) => format!("{k} kbps < {} kbps", self.threshold_kbps),
            _ => format!("{} is mobile broadband", self.device.as_deref().unwrap_or("the link")),
        }
    }
}

/// What the interface to the DC says about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Measured {
    pub device: Option<String>,
    pub kbps: Option<u64>,
    /// A WWAN (mobile broadband) device.
    pub wwan: bool,
}

/// Decides slow or fast. `threshold_kbps` 0 turns detection off; `wwan_is_slow`
/// is "Always treat WWAN connections as a slow link" (`SlowLinkDefaultFor3G`).
pub fn assess(m: Measured, threshold_kbps: u32, wwan_is_slow: bool) -> LinkInfo {
    let slow = threshold_kbps != 0 && (m.kbps.is_some_and(|k| k < u64::from(threshold_kbps)) || (wwan_is_slow && m.wwan));
    LinkInfo { kbps: m.kbps, slow, threshold_kbps, device: m.device }
}

/// Reads the speed of the interface that routes to `dc` (a host name or an address).
pub fn measure(sys: &Sys, dc: &str) -> Measured {
    let Some(device) = dc_address(sys, dc).and_then(|a| route_device(sys, &a)) else {
        log::info!("slow link detection: no route to {dc} found; the link counts as fast");
        return Measured::default();
    };
    let kbps = sysfs_kbps(sys, &device).or_else(|| wifi_kbps(sys, &device));
    let wwan = is_wwan(sys, &device);
    Measured { device: Some(device), kbps, wwan }
}

/// The DC's address: `ip route get` takes no host names.
fn dc_address(sys: &Sys, dc: &str) -> Option<String> {
    if dc.parse::<IpAddr>().is_ok() {
        return Some(dc.to_owned());
    }
    let out = sys.query(Cmd::new("getent").args(["ahosts", dc]).timeout_secs(10)).ok().filter(|o| o.ok())?;
    out.stdout.split_whitespace().next().filter(|a| a.parse::<IpAddr>().is_ok()).map(str::to_owned)
}

/// `ip route get 10.0.0.10` -> "10.0.0.10 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 0".
fn route_device(sys: &Sys, address: &str) -> Option<String> {
    let out = sys.query(Cmd::new("ip").args(["route", "get", address]).timeout_secs(5)).ok().filter(|o| o.ok())?;
    let mut words = out.stdout.split_whitespace();
    words.find(|w| *w == "dev")?;
    // The name goes into a /sys path: an interface name never has a slash.
    words.next().filter(|d| !d.contains('/') && *d != "." && *d != "..").map(str::to_owned)
}

fn net(device: &str, file: &str) -> String {
    format!("/sys/class/net/{device}/{file}")
}

/// The link speed the driver reports, in Mbit/s. A down link fails to read, and
/// unknown is -1. tun and tap devices report a made-up 10 Mbit/s: unknown too.
fn sysfs_kbps(sys: &Sys, device: &str) -> Option<u64> {
    if sys.exists(net(device, "tun_flags")) {
        return None;
    }
    let text = sys.read_string_opt(net(device, "speed")).ok().flatten()?;
    let mbps: i64 = text.trim().parse().ok()?;
    u64::try_from(mbps).ok().filter(|m| *m > 0).map(|m| m * 1000)
}

/// Wi-Fi reports no speed in sysfs; `iw dev <dev> link` gives "tx bitrate: 72.2 MBit/s".
fn wifi_kbps(sys: &Sys, device: &str) -> Option<u64> {
    if !sys.exists(net(device, "wireless")) || !sys.have("iw") {
        return None;
    }
    let out = sys.query(Cmd::new("iw").args(["dev", device, "link"]).timeout_secs(5)).ok().filter(|o| o.ok())?;
    out.stdout.lines().find_map(|l| l.trim().strip_prefix("tx bitrate:")).and_then(parse_bitrate)
}

/// "72.2 MBit/s VHT-MCS 7" -> 72200 kbps.
fn parse_bitrate(s: &str) -> Option<u64> {
    let mut words = s.split_whitespace();
    let n: f64 = words.next()?.parse().ok()?;
    let per_kbit = match words.next()?.to_ascii_lowercase().as_str() {
        "gbit/s" => 1_000_000.0,
        "mbit/s" => 1000.0,
        "kbit/s" => 1.0,
        _ => return None,
    };
    let kbps = (n * per_kbit).round();
    (kbps.is_finite() && kbps > 0.0).then_some(kbps as u64)
}

/// A mobile broadband device: named `wwan*`, or one the kernel marks as WWAN
/// (`DEVTYPE=wwan`, the devices ModemManager drives, such as `cdc_mbim`'s `wwp0s20u4`).
fn is_wwan(sys: &Sys, device: &str) -> bool {
    device.starts_with("wwan") || sys.read_string_opt(net(device, "uevent")).ok().flatten().is_some_and(|u| u.lines().any(|l| l.trim() == "DEVTYPE=wwan"))
}

#[cfg(test)]
pub mod testing {
    //! A link to the DC under a fake root.
    use crate::sys::testing::FakeRunner;
    use crate::sys::Sys;

    /// `dc1.corp.example.com` routes through `device`; `files` are its sysfs attributes.
    pub fn link(sys: &Sys, fake: &FakeRunner, device: &str, files: &[(&str, &str)]) {
        fake.respond("getent ahosts dc1.corp.example.com", 0, "10.0.0.10       STREAM dc1.corp.example.com\n10.0.0.10       DGRAM\n");
        fake.respond("ip route get 10.0.0.10", 0, &format!("10.0.0.10 via 10.0.0.1 dev {device} src 10.0.0.5 uid 0 \n    cache \n"));
        let dir = sys.path(format!("/sys/class/net/{device}"));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, content) in files {
            std::fs::write(dir.join(name), content).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::testing as systest;

    fn measured(device: &str, files: &[(&str, &str)]) -> Measured {
        let (_d, sys, fake) = systest::sys();
        testing::link(&sys, &fake, device, files);
        measure(&sys, "dc1.corp.example.com")
    }

    #[test]
    fn the_speed_of_the_interface_that_routes_to_the_dc() {
        let m = measured("eth0", &[("speed", "100\n")]);
        assert_eq!(m, Measured { device: Some("eth0".into()), kbps: Some(100_000), wwan: false });
        let link = assess(m, DEFAULT_THRESHOLD_KBPS, false);
        assert!(!link.slow);
    }

    #[test]
    fn a_dc_given_as_an_address_needs_no_lookup() {
        let (_d, sys, fake) = systest::sys();
        testing::link(&sys, &fake, "ens18", &[("speed", "1000")]);
        assert_eq!(measure(&sys, "10.0.0.10").kbps, Some(1_000_000));
        assert!(!fake.ran("getent"));
    }

    /// Unknown speed counts as fast: -1, a link that cannot be read, tun/tap
    /// (which report 10 Mbit/s whatever the tunnel does), WireGuard (no speed).
    #[test]
    fn an_unknown_speed_counts_as_fast() {
        for (device, files) in [
            ("eth0", &[("speed", "-1\n")][..]),
            ("tun0", &[("speed", "10\n"), ("tun_flags", "0x1001\n")][..]),
            ("wg0", &[][..]),
            ("wlan0", &[("wireless", "")][..]),
        ] {
            let m = measured(device, files);
            assert_eq!(m.kbps, None, "{device}");
            assert!(!assess(m, DEFAULT_THRESHOLD_KBPS, true).slow, "{device}");
        }
        let (_d, sys, fake) = systest::sys();
        fake.respond("getent ahosts", 2, "");
        assert_eq!(measure(&sys, "dc1.corp.example.com"), Measured::default());
        assert!(!assess(Measured::default(), DEFAULT_THRESHOLD_KBPS, true).slow);
    }

    #[test]
    fn wifi_speed_from_iw() {
        let (_d, sys, fake) = systest::sys();
        systest::install(&sys, "iw");
        testing::link(&sys, &fake, "wlp2s0", &[("wireless", "")]);
        fake.respond("iw dev wlp2s0 link", 0, "Connected to 00:11:22:33:44:55 (on wlp2s0)\n\tSSID: corp\n\trx bitrate: 6.0 MBit/s\n\ttx bitrate: 0.4 MBit/s\n");
        let link = assess(measure(&sys, "dc1.corp.example.com"), DEFAULT_THRESHOLD_KBPS, false);
        assert_eq!((link.kbps, link.slow), (Some(400), true));
        assert_eq!(link.why_slow(), "400 kbps < 500 kbps");
        assert_eq!(parse_bitrate("866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2"), Some(866_700));
        assert_eq!(parse_bitrate("1.2 GBit/s"), Some(1_200_000));
        assert_eq!(parse_bitrate("fast"), None);
    }

    /// `SlowLinkDefaultFor3G`: a WWAN device is slow whatever it reports.
    #[test]
    fn wwan_is_slow_only_when_the_policy_says_so() {
        for (device, files) in [("wwan0", &[][..]), ("wwp0s20u4", &[("uevent", "DEVTYPE=wwan\nINTERFACE=wwp0s20u4\n")][..])] {
            let m = measured(device, files);
            assert!(m.wwan, "{device}");
            assert!(!assess(m.clone(), DEFAULT_THRESHOLD_KBPS, false).slow);
            let link = assess(m, DEFAULT_THRESHOLD_KBPS, true);
            assert!(link.slow);
            assert_eq!(link.why_slow(), format!("{device} is mobile broadband"));
            // 0 turns detection off, mobile broadband included.
            assert!(!assess(measured(device, files), 0, true).slow);
        }
        assert!(!measured("eth0", &[("uevent", "INTERFACE=eth0\n")]).wwan);
        // A modem driven by pppd is not recognised, and reports no speed: fast.
        let ppp = measured("ppp0", &[("uevent", "INTERFACE=ppp0\n")]);
        assert!(!ppp.wwan && ppp.kbps.is_none());
        assert!(!assess(ppp, DEFAULT_THRESHOLD_KBPS, true).slow);
    }

    #[test]
    fn the_threshold_is_in_kbps_and_zero_turns_detection_off() {
        let m = Measured { device: Some("eth0".into()), kbps: Some(100_000), wwan: false };
        assert!(!assess(m.clone(), 100_000, false).slow);
        assert!(assess(m.clone(), 100_001, false).slow);
        assert!(!assess(m, 0, false).slow);
    }

    #[test]
    fn a_device_name_never_leaves_sys_class_net() {
        let (_d, sys, fake) = systest::sys();
        fake.respond("getent ahosts dc1", 0, "10.0.0.10 STREAM dc1\n");
        fake.respond("ip route get 10.0.0.10", 0, "10.0.0.10 dev ../../etc src 10.0.0.5\n");
        assert_eq!(measure(&sys, "dc1"), Measured::default());
    }
}
