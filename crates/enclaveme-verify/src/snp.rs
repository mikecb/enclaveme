//! AMD SEV-SNP attestation reports.
//!
//! Layout from the SEV-SNP firmware ABI specification (ATTESTATION_REPORT).

use std::time::SystemTime;

use enclaveme_core::AttestationEvidence;
use p384::ecdsa::Signature;

use crate::chain::Cert;
use crate::{Claims, Details, Rejection, given};

const REPORT_LEN: usize = 0x4A0;
/// The signature covers everything before it.
const SIGNED_LEN: usize = 0x2A0;
const POLICY_DEBUG: u64 = 1 << 19;

/// AMD's root and intermediate certificates for each processor generation,
/// as served by AMD's key distribution service (kdsintf.amd.com). The
/// roots (ARK) are what everything else is checked against.
const AMD_CHAINS: [&str; 6] = [
    include_str!("roots/amd/amd-Milan-vcek-chain.pem"),
    include_str!("roots/amd/amd-Milan-vlek-chain.pem"),
    include_str!("roots/amd/amd-Genoa-vcek-chain.pem"),
    include_str!("roots/amd/amd-Genoa-vlek-chain.pem"),
    include_str!("roots/amd/amd-Turin-vcek-chain.pem"),
    include_str!("roots/amd/amd-Turin-vlek-chain.pem"),
];

/// AMD's own certificates: (roots, intermediates).
pub(crate) fn amd() -> (Vec<Cert>, Vec<Cert>) {
    let mut roots = Vec::new();
    let mut intermediates = Vec::new();
    for chain in AMD_CHAINS {
        // Each file is the intermediate followed by the root.
        let mut certs = Cert::from_pem(chain.as_bytes());
        if certs.len() == 2 {
            roots.extend(certs.pop());
            intermediates.extend(certs.pop());
        }
    }
    (roots, intermediates)
}

/// Checks a report's signature and the chain from its signing key to one
/// of `roots`, and returns what it says.
pub(crate) fn verify(
    evidence: &AttestationEvidence,
    roots: &[Cert],
    known_intermediates: &[Cert],
    time: SystemTime,
) -> Result<Claims, Rejection> {
    let report: &[u8; REPORT_LEN] = evidence
        .raw
        .as_slice()
        .try_into()
        .map_err(|_| Rejection::Malformed("SEV-SNP report length"))?;
    let u32_at = |at: usize| u32::from_le_bytes(report[at..at + 4].try_into().unwrap());
    let version = u32_at(0x00);
    if !(2..=5).contains(&version) {
        return Err(Rejection::Unsupported("SEV-SNP report version"));
    }
    if u32_at(0x34) != 1 {
        return Err(Rejection::Unsupported("SEV-SNP signature algorithm"));
    }
    // The signing key's certificate comes with the evidence; AMD's
    // intermediates are built in but may be supplied too.
    let supplied: Vec<Cert> = evidence
        .collateral
        .iter()
        .flat_map(|item| certificates(item))
        .collect();
    let signed = &report[..SIGNED_LEN];
    let signature = signature(&report[SIGNED_LEN..])?;
    let signer = supplied
        .iter()
        .find(|cert| cert.signed_p384(signed, &signature))
        .ok_or(Rejection::Untrusted(
            "SEV-SNP report signature: no supplied certificate's key made it",
        ))?;
    if !signer.chains_to(supplied.iter().chain(known_intermediates), roots, time) {
        return Err(Rejection::Untrusted(
            "the SEV-SNP signing key does not chain to an AMD root in date",
        ));
    }

    let policy = u64::from_le_bytes(report[0x08..0x10].try_into().unwrap());
    Ok(Claims {
        report_data: report[0x50..0x90].to_vec(),
        measurement: report[0x90..0xC0].to_vec(),
        debug: policy & POLICY_DEBUG != 0,
        details: Details {
            // CHIP_ID: all zero when the host is set to hide it.
            machine: given(&report[0x1A0..0x1E0]),
            // ID_KEY_DIGEST: all zero for a launch nobody signed.
            launcher: given(&report[0xE0..0x110]),
            // HOST_DATA.
            configuration: given(&report[0xC0..0xE0]),
            // REPORTED_TCB: the version the signing key stands for.
            firmware: Some(report[0x180..0x188].to_vec()),
            later: Vec::new(),
        },
    })
}

/// The report's ECDSA P-384 signature: r then s, each 72 bytes,
/// little-endian, zero-padded.
fn signature(bytes: &[u8]) -> Result<Signature, Rejection> {
    const BAD: Rejection = Rejection::Malformed("SEV-SNP report signature");
    let scalar = |field: &[u8]| -> Result<[u8; 48], Rejection> {
        let (value, padding) = field.split_at(48);
        if padding.iter().any(|&byte| byte != 0) {
            return Err(BAD);
        }
        let mut big_endian: [u8; 48] = value.try_into().unwrap();
        big_endian.reverse();
        Ok(big_endian)
    };
    let r = scalar(&bytes[..72])?;
    let s = scalar(&bytes[72..144])?;
    Signature::from_scalars(r, s).map_err(|_| BAD)
}

/// The certificates in one piece of collateral: a single certificate (DER
/// or PEM), a PEM chain, or the certificate table a host hands a guest.
fn certificates(item: &[u8]) -> Vec<Cert> {
    if let Some(cert) = Cert::from_der(item) {
        return vec![cert];
    }
    let pem = Cert::from_pem(item);
    if !pem.is_empty() {
        return pem;
    }
    certificate_table(item)
}

/// The "cert_table" of the GHCB specification: entries of a 16-byte GUID,
/// a 4-byte offset and a 4-byte length, ended by an all-zero entry; the
/// offsets point at DER certificates further on in the same buffer.
fn certificate_table(table: &[u8]) -> Vec<Cert> {
    let mut certs = Vec::new();
    for entry in table.as_chunks::<24>().0 {
        if entry[..16].iter().all(|&byte| byte == 0) {
            break;
        }
        let offset = u32::from_le_bytes(entry[16..20].try_into().unwrap()) as usize;
        let length = u32::from_le_bytes(entry[20..24].try_into().unwrap()) as usize;
        let der = offset
            .checked_add(length)
            .and_then(|end| table.get(offset..end));
        // Entries that are not certificates (or not ones we can read) are
        // skipped: an unreadable certificate can only make the chain fail.
        certs.extend(der.and_then(Cert::from_der));
    }
    certs
}
