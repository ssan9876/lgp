//! Public Key Policies certificate blobs (AC1 of parity-trusted-roots).
//!
//! `fixtures/certs/Registry.pol` is built to the layout GPMC saves Computer
//! Configuration > Windows Settings > Security Settings > Public Key Policies >
//! Trusted Root Certification Authorities in, around a throwaway test CA
//! (`root-ca.der`, CN=lgp test root CA, O=example); `gen.sh` there makes them.
//! A Registry.pol exported from GPMC in the lab replaces it once captured
//! (anonymized: import a self-made test CA, never a real one).

use lgp_core::certblob::{der_certificate, parse, root_thumbprint, unsupported_property, CertBlobError, BLOB_VALUE};
use lgp_core::registry::{PolicyRegistry, Source};
use lgp_core::regpol::{self, RegValue};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/certs/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The SHA-1 of root-ca.der, as `sha1sum` printed it when the fixture was made.
const ROOT_THUMBPRINT: &str = "d2e812a002271d93eacdc530272f3d46bac11c96";

/// AC1: the Root\Certificates entry of a GPMC-style Registry.pol yields the DER
/// certificate (property 32), byte for byte, under its thumbprint.
#[test]
fn ac1_gpmc_registry_pol_root_entry_yields_the_der_certificate() {
    let entries = regpol::parse(&fixture("Registry.pol")).unwrap();
    let mut reg = PolicyRegistry::new();
    reg.apply(&entries, &Source::new("{31B2F340-016D-11D2-945F-00C04FB984F9}", "PKI Roots"));
    let roots: Vec<_> = reg.iter().filter_map(|s| Some((root_thumbprint(&s.key)?, s))).collect();
    assert_eq!(roots.len(), 1, "the CRLs/CTLs key markers are not certificates");
    let (thumb, setting) = &roots[0];
    assert_eq!(thumb, ROOT_THUMBPRINT);
    assert!(setting.name.eq_ignore_ascii_case(BLOB_VALUE));
    let RegValue::Binary(blob) = &setting.value else { panic!("Blob is REG_BINARY, got {:?}", setting.value) };
    assert_eq!(der_certificate(blob).unwrap(), fixture("root-ca.der"));
    assert_eq!(blob, &fixture("root-ca.blob"));
}

/// AC1: a truncated or malformed blob is an error, never a panic and never a
/// partial certificate (fuzz-style: every truncation, every single-byte change
/// of the property headers, and pseudo-random corruption).
#[test]
fn ac1_truncated_or_malformed_blobs_are_rejected_without_panic() {
    let blob = fixture("root-ca.blob");
    let der = fixture("root-ca.der");
    // Every proper prefix: the last property (the certificate) is incomplete, or missing.
    for n in 0..blob.len() {
        let r = der_certificate(&blob[..n]);
        assert!(r.is_err(), "prefix of {n} bytes gave {:?}", r.map(|d| d.len()));
    }
    // Trailing bytes too short to be a property header.
    for extra in 1..12 {
        let mut b = blob.clone();
        b.extend(vec![0u8; extra]);
        assert!(matches!(der_certificate(&b), Err(CertBlobError::Truncated(_))), "{extra} trailing bytes");
    }
    // Altered header bytes may point the parser at other bytes of the blob: only the
    // bounds matter here, because the agent's validation hashes and parses what it returns.
    let mut headers = Vec::new();
    let mut pos = 0;
    while pos < blob.len() {
        headers.extend(pos..pos + 12);
        pos += 12 + u32::from_le_bytes(blob[pos + 8..pos + 12].try_into().unwrap()) as usize;
    }
    assert_eq!(headers.len(), 5 * 12, "five properties");
    for &i in &headers {
        for v in [0x00, 0x01, 0x20, 0x7F, 0x80, 0xFF] {
            let mut b = blob.clone();
            b[i] = v;
            if let Ok(d) = der_certificate(&b) {
                assert!(!d.is_empty() && d.len() <= b.len() - 12, "byte {i} = {v:#x} gave {} bytes", d.len());
            }
        }
    }
    // Pseudo-random corruption (xorshift, fixed seed): never a panic.
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..5000 {
        let mut b = blob.clone();
        for _ in 0..(next() % 8 + 1) {
            let i = (next() as usize) % b.len();
            b[i] = next() as u8;
        }
        let cut = (next() as usize) % (b.len() + 1);
        let _ = der_certificate(&b[..cut]);
    }
    // Lengths that run past the end, up to u32::MAX.
    for len in [der.len() as u32 + 1, 0x8000_0000, u32::MAX] {
        let mut b = 32u32.to_le_bytes().to_vec();
        b.extend(1u32.to_le_bytes());
        b.extend(len.to_le_bytes());
        b.extend(&der);
        assert_eq!(der_certificate(&b), Err(CertBlobError::Truncated(12)));
    }
}

/// AC1: the blob's property ids come back, so GPMC's "Certificate purposes"
/// (property 9, "Enable only the following purposes"; 122, disabled purposes)
/// are seen; the plain fixture carries only harmless cached properties.
#[test]
fn ac1_purpose_restrictions_in_the_blob_are_named() {
    let plain = parse(&fixture("root-ca.blob")).unwrap();
    assert_eq!(plain.properties, [3, 4, 20, 15, 32]);
    assert_eq!(unsupported_property(&plain.properties), None);
    for (name, props, refused) in [("root-ca-eku.blob", [3, 20, 9, 32], 9), ("root-ca-disallowed.blob", [3, 20, 122, 32], 122)] {
        let b = parse(&fixture(name)).unwrap();
        assert_eq!(b.der, fixture("root-ca.der"), "{name}");
        assert_eq!(b.properties, props, "{name}");
        assert_eq!(unsupported_property(&b.properties).map(|p| p.0), Some(refused), "{name}");
    }
}
