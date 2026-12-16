//! WMI filters from LDAP (msWMI-Parm2) and the WQL queries in them: parsing
//! and evaluation must not panic, overflow the stack or hang.
#![no_main]

use std::collections::BTreeMap;

use lgp_core::wmi;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let facts: BTreeMap<String, String> = [
        ("ID", "ubuntu"),
        ("IDLike", "debian"),
        ("VersionID", "24.04"),
        ("PrettyName", "Ubuntu 24.04.1 LTS (Noble Numbat) on a long host name"),
        ("Hostname", "web01.corp.example.com"),
        ("Architecture", "x86_64"),
        ("KernelRelease", "6.8.0-45-generic"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let text = String::from_utf8_lossy(data);
    if let Ok(queries) = wmi::parse_parm2(&text) {
        let _ = wmi::evaluate(&queries, &facts);
    }
    let _ = wmi::evaluate_query(&text, &facts);
});
