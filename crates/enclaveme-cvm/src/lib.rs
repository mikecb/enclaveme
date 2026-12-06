//! AMD SEV-SNP and Intel TDX confidential VM backend for EnclaveMe.
//!
//! **EXPERIMENT. This project is an experiment. It has not been audited or
//! reviewed. Do not use it to protect anything that matters.**
//!
//! For a process running *inside* a confidential VM: it gets the hardware's
//! signed evidence about the VM, with data of the caller's choice bound into
//! it. Most applications use this through the `enclaveme` crate, whose
//! `detect()` finds the VM by itself.
//!
//! Evidence comes from the Linux kernel's report interface (configfs-tsm,
//! Linux 6.7 and later), which is the same few file operations for both
//! vendors: an SEV-SNP attestation report with its certificate table, or a
//! TDX quote.
//!
//! # Limits of this version
//!
//! - **Not yet run on real hardware.** It is tested against a stand-in for
//!   the kernel interface only.
//! - Asking for evidence usually needs root, because of the permissions on
//!   the kernel interface.
//! - No derived keys yet ([`ComputeEnclave::derive_key`] is unsupported).
//! - Azure confidential VMs, which hand out reports through a virtual TPM
//!   instead, are not detected.
//! - Evidence is returned as the hardware gave it. Checking it is the job of
//!   a verifier, somewhere else.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use enclaveme_core::{AttestationEvidence, ComputeEnclave, Error, Result, TeeKind};
use zeroize::Zeroizing;

/// How much caller data SEV-SNP and TDX bind into a report.
pub const REPORT_DATA_LEN: usize = 64;

/// Where the kernel takes report requests, when configfs is in its usual
/// place.
const REPORTS: &str = "/sys/kernel/config/tsm/report";

/// The confidential VM this process is running in.
#[derive(Clone, Debug)]
pub struct Cvm {
    kind: TeeKind,
    reports: PathBuf,
}

impl Cvm {
    /// Finds the confidential VM this process is in, if it is in one.
    ///
    /// It looks for the guest devices the kernel creates, which needs no
    /// privileges. Nothing here proves anything; the evidence does.
    pub fn detect() -> Option<Self> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        let kind = if Path::new("/dev/sev-guest").exists() {
            TeeKind::SevSnp
        } else if Path::new("/dev/tdx_guest").exists() {
            TeeKind::Tdx
        } else {
            return None;
        };
        Some(Cvm::with_reports(kind, REPORTS))
    }

    /// A confidential VM of a known kind whose kernel report interface is at
    /// `reports`, for when configfs is mounted somewhere unusual.
    pub fn with_reports(kind: TeeKind, reports: impl Into<PathBuf>) -> Self {
        Cvm {
            kind,
            reports: reports.into(),
        }
    }
}

impl ComputeEnclave for Cvm {
    fn kind(&self) -> TeeKind {
        self.kind
    }

    /// Evidence with `report_data` (at most 64 bytes, padded with zeros)
    /// bound into it: an SEV-SNP attestation report with the host's
    /// certificate table as collateral, or a TDX quote.
    fn attest(&self, report_data: &[u8]) -> Result<AttestationEvidence> {
        if report_data.len() > REPORT_DATA_LEN {
            return Err(Error::InvalidInput("report data: at most 64 bytes"));
        }
        let mut data = [0u8; REPORT_DATA_LEN];
        data[..report_data.len()].copy_from_slice(report_data);

        let request = Request::open(&self.reports)?;
        let (raw, certificates) = read_report(&request.0, self.kind, &data)?;
        let mut evidence = AttestationEvidence::environment(self.kind, raw);
        evidence.collateral.extend(certificates);
        Ok(evidence)
    }

    fn derive_key(&self, _context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        Err(Error::Unsupported {
            capability: "keys derived from the confidential VM's identity",
        })
    }
}

/// One request to the kernel: a directory we create, removed again when
/// this is dropped.
struct Request(PathBuf);

impl Request {
    fn open(reports: &Path) -> Result<Self> {
        // The kernel keeps separate state per directory, so a name of our
        // own means nobody else's request can get mixed up with this one.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "enclaveme-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = reports.join(name);
        fs::create_dir(&path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Unsupported {
                capability: "attestation reports: needs Linux 6.7 or later with configfs mounted",
            },
            io::ErrorKind::PermissionDenied => Error::Backend(
                format!(
                    "no permission to ask for an attestation report in {}; \
                     this usually needs root",
                    reports.display()
                )
                .into(),
            ),
            _ => failed("asking for an attestation report", &e),
        })?;
        Ok(Request(path))
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn failed(doing: &str, e: &io::Error) -> Error {
    Error::Backend(format!("{doing}: {e}").into())
}

/// Runs one request in the kernel's directory for it: the data goes into
/// `inblob`, the report comes out of `outblob`.
fn read_report(
    request: &Path,
    kind: TeeKind,
    data: &[u8; REPORT_DATA_LEN],
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let expected = match kind {
        TeeKind::SevSnp => "sev_guest",
        TeeKind::Tdx => "tdx_guest",
        _ => {
            return Err(Error::Unsupported {
                capability: "this kind of TEE (SEV-SNP and TDX only)",
            });
        }
    };
    let provider = fs::read_to_string(request.join("provider"))
        .map_err(|e| failed("reading the report provider", &e))?;
    if provider.trim() != expected {
        return Err(Error::Backend(
            format!(
                "expected reports from {expected}, but the kernel offers {:?}",
                provider.trim()
            )
            .into(),
        ));
    }

    fs::write(request.join("inblob"), data).map_err(|e| failed("writing report data", &e))?;
    let raw = fs::read(request.join("outblob"))
        .map_err(|e| failed("reading the attestation report", &e))?;
    if raw.is_empty() {
        return Err(Error::Backend("the kernel returned an empty report".into()));
    }
    // The certificates the host supplied for checking an SNP report. They
    // are optional, and TDX has none here.
    let certificates = fs::read(request.join("auxblob"))
        .ok()
        .filter(|certificates| !certificates.is_empty());

    // The kernel counts writes to a request. Exactly one, ours, means the
    // report read above answers the data written above.
    let generation = fs::read_to_string(request.join("generation"))
        .map_err(|e| failed("reading the report generation", &e))?;
    if generation.trim() != "1" {
        return Err(Error::Backend(
            "the attestation report request was changed by someone else".into(),
        ));
    }
    Ok((raw, certificates))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: [u8; REPORT_DATA_LEN] = [0xAB; REPORT_DATA_LEN];

    /// A request directory as the kernel would present it after one write.
    fn request(provider: &str, generation: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("provider"), provider).unwrap();
        fs::write(dir.path().join("generation"), generation).unwrap();
        fs::write(dir.path().join("outblob"), b"the report").unwrap();
        dir
    }

    #[test]
    fn snp_report_with_certificates() {
        let dir = request("sev_guest\n", "1\n");
        fs::write(dir.path().join("auxblob"), b"certificates").unwrap();
        let (raw, certificates) = read_report(dir.path(), TeeKind::SevSnp, &DATA).unwrap();
        assert_eq!(raw, b"the report");
        assert_eq!(certificates.unwrap(), b"certificates");
        assert_eq!(fs::read(dir.path().join("inblob")).unwrap(), DATA);
    }

    #[test]
    fn tdx_quote_without_certificates() {
        let dir = request("tdx_guest\n", "1\n");
        let (raw, certificates) = read_report(dir.path(), TeeKind::Tdx, &DATA).unwrap();
        assert_eq!(raw, b"the report");
        assert!(certificates.is_none());

        // An empty certificate table is the same as none.
        fs::write(dir.path().join("auxblob"), b"").unwrap();
        let (_, certificates) = read_report(dir.path(), TeeKind::Tdx, &DATA).unwrap();
        assert!(certificates.is_none());
    }

    #[test]
    fn wrong_provider_is_refused() {
        let dir = request("tdx_guest\n", "1\n");
        assert!(matches!(
            read_report(dir.path(), TeeKind::SevSnp, &DATA),
            Err(Error::Backend(_))
        ));
        // Nothing was asked of a provider we did not expect.
        assert!(!dir.path().join("inblob").exists());
    }

    #[test]
    fn interference_is_refused() {
        let dir = request("sev_guest\n", "2\n");
        assert!(matches!(
            read_report(dir.path(), TeeKind::SevSnp, &DATA),
            Err(Error::Backend(_))
        ));
    }

    #[test]
    fn empty_report_is_refused() {
        let dir = request("sev_guest\n", "1\n");
        fs::write(dir.path().join("outblob"), b"").unwrap();
        assert!(matches!(
            read_report(dir.path(), TeeKind::SevSnp, &DATA),
            Err(Error::Backend(_))
        ));
    }

    #[test]
    fn other_tees_are_unsupported() {
        let dir = request("sev_guest\n", "1\n");
        assert!(matches!(
            read_report(dir.path(), TeeKind::Nitro, &DATA),
            Err(Error::Unsupported { .. })
        ));
    }

    #[test]
    fn requests_are_cleaned_up() {
        // A plain directory stands in for the kernel's: the request can be
        // made, but nothing answers it.
        let reports = tempfile::tempdir().unwrap();
        let cvm = Cvm::with_reports(TeeKind::SevSnp, reports.path());
        assert!(matches!(cvm.attest(&[1, 2, 3]), Err(Error::Backend(_))));
        assert_eq!(fs::read_dir(reports.path()).unwrap().count(), 0);
    }

    #[test]
    fn missing_interface_is_unsupported() {
        let reports = tempfile::tempdir().unwrap();
        let cvm = Cvm::with_reports(TeeKind::Tdx, reports.path().join("absent"));
        assert!(matches!(
            cvm.attest(&[1, 2, 3]),
            Err(Error::Unsupported { .. })
        ));
    }

    #[test]
    fn too_much_report_data_is_refused() {
        let cvm = Cvm::with_reports(TeeKind::Tdx, "/nonexistent");
        assert!(matches!(
            cvm.attest(&[0; REPORT_DATA_LEN + 1]),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            cvm.derive_key(b"context"),
            Err(Error::Unsupported { .. })
        ));
    }
}
