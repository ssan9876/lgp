//! Distinguished names from LDAP: splitting and the OU chain must not panic,
//! and an escaped filter value has no filter syntax left in it.
#![no_main]

use lgp_core::dn;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = (dn::split_dn(&text), dn::ou_chain(&text), dn::domain_dn(&text), dn::dn_to_domain(&text), dn::domain_to_dn(&text));
    let escaped = dn::escape_filter(&text);
    assert!(!escaped.contains(['*', '(', ')', '\0']));
});
