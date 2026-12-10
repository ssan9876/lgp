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
//! The DER certificate itself is property 32 (`CERT_CERT_PROP_ID`); the other
//! properties (hashes, key identifier, friendly name) are cached values the
//! certificate does not depend on, and are ignored.
//!
//! This only takes the bytes out. Whether they are a certificate worth trusting
//! is decided by the agent (`certs::accept`), never here.

/// `CERT_CERT_PROP_ID`: the encoded certificate.
pub const CERT_CERT_PROP_ID: u32 = 32;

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

/// The DER certificate (property 32) of a serialized certificate blob. Every
/// property must be complete: a blob cut short anywhere, or with a length that
/// runs past its end, is rejected rather than read in part.
pub fn der_certificate(blob: &[u8]) -> Result<Vec<u8>, CertBlobError> {
    let mut pos = 0usize;
    let mut cert: Option<&[u8]> = None;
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
        pos = end;
    }
    match cert {
        None => Err(CertBlobError::NoCertificate),
        Some([]) => Err(CertBlobError::Empty),
        Some(der) => Ok(der.to_vec()),
    }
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
