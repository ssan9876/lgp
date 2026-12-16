//! Certificate blobs from a GPO's Registry.pol (Public Key Policies): parsing
//! must not panic, and an accepted blob always carries a certificate.
#![no_main]

use lgp_core::certblob;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(blob) = certblob::parse(data) {
        assert!(!blob.der.is_empty());
        assert!(blob.properties.contains(&certblob::CERT_CERT_PROP_ID));
        let _ = certblob::unsupported_property(&blob.properties);
    }
    let _ = certblob::root_thumbprint(&String::from_utf8_lossy(data));
});
