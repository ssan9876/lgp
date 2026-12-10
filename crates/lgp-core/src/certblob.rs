//! The certificate blobs GPMC stores in `Registry.pol` for Public Key Policies.
//!
//! Computer Configuration > Windows Settings > Security Settings > Public Key
//! Policies > Trusted Root Certification Authorities keeps each certificate as
//! `Software\Policies\Microsoft\SystemCertificates\Root\Certificates\<SHA-1
//! thumbprint>`, value `Blob` (REG_BINARY). The blob is a serialized certificate
//! store element (what `CertSerializeCertificateStoreElement` writes): a list of
//! properties, each
//!
//! ```text
//! u32 LE  property id
//! u32 LE  reserved (1)
//! u32 LE  length
//! [length] data
//! ```
//!
//! The DER certificate itself is property 32 (`CERT_CERT_PROP_ID`). The other
//! properties are not all harmless: some are cached values (hashes, key
//! identifier, friendly name), but others restrict how Windows trusts the
//! certificate, such as GPMC's "Certificate purposes" (property 9, "Enable only
//! the following purposes", and 122, disabled purposes). The Linux trust store
//! cannot express those, so [`parse`] returns every property id and
//! [`unsupported_property`] names the first one a root may not carry.
//!
//! This only takes the bytes out. Whether they are a certificate worth trusting
//! is decided by the agent (`certs::accept`), never here.

/// `CERT_CERT_PROP_ID`: the encoded certificate.
pub const CERT_CERT_PROP_ID: u32 = 32;
/// `CERT_ENHKEY_USAGE_PROP_ID`: the purposes Windows limits the certificate to.
pub const CERT_ENHKEY_USAGE_PROP_ID: u32 = 9;
/// `CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID`: purposes Windows disables for it.
pub const CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID: u32 = 122;

/// Properties (wincrypt.h `CERT_*_PROP_ID`, Windows SDK 10.0.26100) that only cache
/// or describe what the certificate already says, so trusting the certificate alone
/// loses nothing: SHA-1 (3), MD5 (4), friendly name (11), description (13),
/// signature hash (15), key identifier (20), issuer public key MD5 (24), subject
/// public key MD5 (25), issuer and serial MD5 (28), subject name MD5 (29), and the
/// values CryptoAPI caches from the certificate while building chains: signature
/// hash algorithm (89), subject public key bit length (92), CNG public key bit
/// length (93), issuer public key bit length (94), issuer chain signature hash
/// algorithm (95) and public key bit length (96); SHA-256 (107). Any other property
/// may change how Windows trusts it, and is refused.
pub const HARMLESS_PROPERTIES: &[u32] = &[3, 4, 11, 13, 15, 20, 24, 25, 28, 29, 89, 92, 93, 94, 95, 96, 107];

/// Registry key (under HKLM) of the GPO's Trusted Root Certification Authorities.
pub const ROOT_CERTIFICATES_KEY: &str = r"Software\Policies\Microsoft\SystemCertificates\Root\Certificates";

/// The value holding each certificate's blob.
pub const BLOB_VALUE: &str = "Blob";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CertBlobError {
    #[error("certificate blob is truncated at byte {0}")]
    Truncated(usize),
    #[error("certificate blob has no certificate (property 32)")]
    NoCertificate,
    #[error("certificate blob has more than one certificate (property 32)")]
    Duplicate,
    #[error("certificate blob has an empty certificate (property 32)")]
    Empty,
}

/// A parsed certificate blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertBlob {
    /// The DER certificate (property 32).
    pub der: Vec<u8>,
    /// Every property id in the blob, in order, 32 included.
    pub properties: Vec<u32>,
}

/// Parses a serialized certificate blob. Every property must be complete: a blob
/// cut short anywhere, or with a length that runs past its end, is rejected
/// rather than read in part.
pub fn parse(blob: &[u8]) -> Result<CertBlob, CertBlobError> {
    let mut pos = 0usize;
    let mut cert: Option<&[u8]> = None;
    let mut properties = Vec::new();
    while pos < blob.len() {
        let header = blob.get(pos..pos + 12).ok_or(CertBlobError::Truncated(pos))?;
        let id = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
        let start = pos + 12;
        let end = start.checked_add(len).filter(|&e| e <= blob.len()).ok_or(CertBlobError::Truncated(start))?;
        if id == CERT_CERT_PROP_ID {
            if cert.is_some() {
                return Err(CertBlobError::Duplicate);
            }
            cert = Some(&blob[start..end]);
        }
        properties.push(id);
        pos = end;
    }
    match cert {
        None => Err(CertBlobError::NoCertificate),
        Some([]) => Err(CertBlobError::Empty),
        Some(der) => Ok(CertBlob { der: der.to_vec(), properties }),
    }
}

/// The DER certificate (property 32) of a serialized certificate blob ([`parse`]).
pub fn der_certificate(blob: &[u8]) -> Result<Vec<u8>, CertBlobError> {
    parse(blob).map(|b| b.der)
}

/// The first property in `properties` that a trusted root may not carry, with
/// why: purpose restrictions (9, 122) and anything not in [`HARMLESS_PROPERTIES`].
pub fn unsupported_property(properties: &[u32]) -> Option<(u32, &'static str)> {
    properties.iter().find_map(|&id| match id {
        CERT_ENHKEY_USAGE_PROP_ID => Some((id, "Windows trusts it only for the purposes the GPO selected, which the Linux trust store cannot limit")),
        CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID => Some((id, "the GPO disables purposes for it, which the Linux trust store cannot express")),
        CERT_CERT_PROP_ID => None,
        _ if HARMLESS_PROPERTIES.contains(&id) => None,
        _ => Some((id, "it is a property that may change how Windows trusts the certificate")),
    })
}

/// The thumbprint a `Root\Certificates\<thumbprint>` key names, lower case, if
/// `key` is such a key (case-insensitive, with or without surrounding `\`).
pub fn root_thumbprint(key: &str) -> Option<String> {
    let key = key.trim_matches('\\');
    let prefix = ROOT_CERTIFICATES_KEY;
    if key.len() <= prefix.len() + 1 || !key.is_char_boundary(prefix.len()) || !key[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = key[prefix.len()..].strip_prefix('\\')?;
    (!rest.contains('\\') && !rest.is_empty()).then(|| rest.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prop(id: u32, data: &[u8]) -> Vec<u8> {
        let mut v = id.to_le_bytes().to_vec();
        v.extend(1u32.to_le_bytes());
        v.extend((data.len() as u32).to_le_bytes());
        v.extend(data);
        v
    }

    #[test]
    fn takes_property_32_and_skips_the_others() {
        let mut b = prop(3, &[0xAA; 20]);
        b.extend(prop(32, b"\x30\x03\x02\x01\x01"));
        b.extend(prop(11, b"n\0a\0m\0e\0\0\0"));
        assert_eq!(der_certificate(&b).unwrap(), b"\x30\x03\x02\x01\x01");
    }

    #[test]
    fn rejects_missing_empty_and_duplicate_certificates() {
        assert_eq!(der_certificate(&[]), Err(CertBlobError::NoCertificate));
        assert_eq!(der_certificate(&prop(3, &[1; 20])), Err(CertBlobError::NoCertificate));
        assert_eq!(der_certificate(&prop(32, &[])), Err(CertBlobError::Empty));
        let mut two = prop(32, &[1]);
        two.extend(prop(32, &[2]));
        assert_eq!(der_certificate(&two), Err(CertBlobError::Duplicate));
    }

    #[test]
    fn a_length_past_the_end_does_not_overflow() {
        let mut b = 32u32.to_le_bytes().to_vec();
        b.extend(1u32.to_le_bytes());
        b.extend(u32::MAX.to_le_bytes());
        b.extend([0x30; 8]);
        assert_eq!(der_certificate(&b), Err(CertBlobError::Truncated(12)));
    }

    #[test]
    fn properties_are_returned_and_restrictions_named() {
        let mut b = prop(3, &[0xAA; 20]);
        b.extend(prop(9, b"\x30\x00"));
        b.extend(prop(32, b"\x30\x00"));
        assert_eq!(parse(&b).unwrap().properties, [3, 9, 32]);
        assert_eq!(unsupported_property(&[3, 4, 11, 15, 20, 25, 32]), None);
        assert_eq!(unsupported_property(&[3, 9, 32]).map(|p| p.0), Some(9));
        assert_eq!(unsupported_property(&[122, 32]).map(|p| p.0), Some(122));
        assert_eq!(unsupported_property(&[2, 32]).map(|p| p.0), Some(2), "not on the list: refused");
        // Cached chain-building values CryptoAPI sets from the certificate itself.
        assert_eq!(unsupported_property(&[3, 89, 92, 93, 94, 95, 96, 107, 32]), None);
        // Each property that restricts or conditions trust stays refused: enhanced key
        // usage (9), root program certificate policies (83), name constraints (84),
        // disallowed filetime (104), root program chain policies (105), disallowed
        // enhanced key usage (122), not-before filetime (126) and its key usage (127).
        for id in [9, 83, 84, 104, 105, 122, 126, 127] {
            assert!(!HARMLESS_PROPERTIES.contains(&id), "{id}");
            assert_eq!(unsupported_property(&[3, id, 32]).map(|p| p.0), Some(id), "{id}");
        }
    }

    #[test]
    fn root_certificate_keys() {
        let k = format!("{ROOT_CERTIFICATES_KEY}\\D2E812A002271D93EACDC530272F3D46BAC11C96");
        assert_eq!(root_thumbprint(&k).as_deref(), Some("d2e812a002271d93eacdc530272f3d46bac11c96"));
        assert_eq!(root_thumbprint(&format!("\\{}\\", k.to_ascii_lowercase())).as_deref(), Some("d2e812a002271d93eacdc530272f3d46bac11c96"));
        assert_eq!(root_thumbprint(ROOT_CERTIFICATES_KEY), None);
        assert_eq!(root_thumbprint(&format!("{ROOT_CERTIFICATES_KEY}\\AB\\Sub")), None);
        assert_eq!(root_thumbprint(r"Software\Policies\Microsoft\SystemCertificates\CA\Certificates\AB"), None);
        assert_eq!(root_thumbprint(r"Software\Policies\Microsoft\SystemCertificates\Disallowed\Certificates\AB"), None);
        assert_eq!(root_thumbprint("é"), None);
    }
}
