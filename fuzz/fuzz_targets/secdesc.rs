//! A GPO's nTSecurityDescriptor from LDAP: security filtering must not panic
//! on any bytes; nor may GUID parsing on any text.
#![no_main]

use lgp_core::secdesc;
use lgp_core::sid::{self, Sid};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sids = [Sid::well_known(sid::EVERYONE), Sid::well_known(sid::AUTHENTICATED_USERS), Sid::well_known("S-1-5-21-1-2-3-1104")];
    let _ = secdesc::can_apply_group_policy(data, &sids);
    let _ = secdesc::has_control_access(data, &sids[..1], &[0; 16]);
    let _ = secdesc::guid_to_bytes(&String::from_utf8_lossy(data));
});
