//! gPLink and gPCWQLFilter values from LDAP: parsing must not panic, and every
//! link it returns names a GPO by a braced GUID.
#![no_main]

use lgp_core::{gplink, gpo, secdesc};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    for link in gplink::parse_gplink(&text) {
        assert!(link.guid.starts_with('{') && link.guid.ends_with('}'));
        // What names a GPO is a GUID to every reader of one (#90).
        assert!(!gpo::is_guid(&link.guid) || secdesc::guid_to_bytes(&link.guid).is_some());
        let _ = (link.disabled(), link.enforced());
    }
    let _ = gpo::wmi_filter_id(&text);
});
