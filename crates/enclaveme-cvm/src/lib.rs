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
//! - Derived keys ([`ComputeEnclave::derive_key`]) on SEV-SNP only: TDX
//!   has no key of its own to derive them from. See [`Cvm::derive_key`].
//! - Azure confidential VMs, which hand out reports through a virtual TPM
//!   instead, are not detected.
//! - Evidence is returned as the hardware gave it. Checking it is the job of
//!   a verifier, somewhere else.

// One call needs `unsafe`: the ioctl that asks the SEV-SNP guest device
// for a derived key (`snp::ask`). Nothing else may use it.
#![deny(unsafe_code)]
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

    /// A key that only this VM, launched the same way, can derive again.
    ///
    /// On SEV-SNP, the secure processor derives a key from the chip's own
    /// key (the VCEK), the VM's launch measurement and its guest policy,
    /// and the VM's privilege level (VMPL); `context` is then mixed in
    /// here with HKDF-SHA-512. The same code launched the same way on the
    /// same machine gets the same key after a restart. Another VM, or a
    /// changed one, gets another key, and so does the same VM on another
    /// machine. The host never sees it.
    ///
    /// Not mixed in: the firmware's version (TCB), the image and family
    /// ids and the guest SVN. Whether a firmware update changes the chip
    /// key it is derived from is to be confirmed on real hardware.
    ///
    /// Needs the SEV-SNP guest device, which usually needs root. Fails with
    /// [`Error::Unsupported`] on TDX, which has no key to derive from, and
    /// where the host has withheld the chip key from guests (MaskChipKey).
    fn derive_key(&self, context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if self.kind != TeeKind::SevSnp {
            return Err(Error::Unsupported {
                capability: "keys derived from the confidential VM's identity (SEV-SNP only)",
            });
        }
        let root = snp::derived_key()?;
        expand(&root, context)
    }
}

/// What every derived key is made from the hardware's key with.
const DERIVE_LABEL: &[u8] = b"enclaveme-cvm derived key v1\0";

/// The key for `context` from the hardware's key `root`.
fn expand(root: &[u8; 32], context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha512>::new(None, root)
        .expand_multi_info(&[DERIVE_LABEL, context], key.as_mut())
        .map_err(|_| Error::Backend("deriving a key".into()))?;
    Ok(key)
}

#[cfg(target_os = "linux")]
mod snp {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    use enclaveme_core::{Error, Result};
    use zeroize::{Zeroize, Zeroizing};

    /// The guest device the kernel offers inside an SEV-SNP VM.
    const DEVICE: &str = "/dev/sev-guest";

    /// `SNP_GET_DERIVED_KEY`: `_IOWR('S', 0x1, struct snp_guest_request_ioctl)`
    /// from the kernel's `include/uapi/linux/sev-guest.h`.
    const SNP_GET_DERIVED_KEY: u32 =
        (3 << 30) | ((size_of::<GuestRequest>() as u32) << 16) | ((b'S' as u32) << 8) | 0x1;

    /// `struct snp_guest_request_ioctl`.
    #[repr(C)]
    struct GuestRequest {
        msg_version: u8,
        request: u64,
        response: u64,
        /// Firmware error in the low half, the hypervisor's in the high.
        exitinfo2: u64,
    }

    /// `struct snp_derived_key_req`, which is the firmware's `MSG_KEY_REQ`
    /// (SEV-SNP firmware ABI, table "MSG_KEY_REQ"), with room for the
    /// launch mitigation vector that later kernels added. It is zero, and
    /// not selected, so firmware that has none reads the same request.
    #[repr(C)]
    #[derive(Default)]
    struct KeyRequest {
        root_key_select: u32,
        reserved: u32,
        guest_field_select: u64,
        vmpl: u32,
        guest_svn: u32,
        tcb_version: u64,
        launch_mit_vector: u64,
    }

    /// `struct snp_derived_key_resp`: the firmware's `MSG_KEY_RSP`, a
    /// status, then the key at byte 32.
    #[repr(C)]
    struct KeyResponse {
        data: [u8; 64],
    }

    /// `GUEST_FIELD_SELECT` bits: the guest policy and the launch
    /// measurement are mixed in.
    const GUEST_POLICY: u64 = 1 << 0;
    const MEASUREMENT: u64 = 1 << 3;

    /// The key the secure processor derives for this VM: rooted in the
    /// chip's VCEK, with the launch measurement and guest policy mixed in.
    pub(super) fn derived_key() -> Result<Zeroizing<[u8; 32]>> {
        let device = File::open(DEVICE).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Unsupported {
                capability: "derived keys: there is no /dev/sev-guest",
            },
            io::ErrorKind::PermissionDenied => Error::Backend(
                "no permission to open /dev/sev-guest for a derived key; \
                 this usually needs root"
                    .into(),
            ),
            _ => Error::Backend(format!("opening /dev/sev-guest: {e}").into()),
        })?;
        // The privilege level mixed in may not be more privileged than
        // the one the VM runs at, which is 0 unless something such as an
        // SVSM runs below it. The first level the processor accepts is
        // the VM's own, so the same VM always gets the same key.
        let mut refused = String::new();
        for vmpl in 0..=3 {
            let request = KeyRequest {
                root_key_select: 0, // the VCEK
                guest_field_select: GUEST_POLICY | MEASUREMENT,
                vmpl,
                ..KeyRequest::default()
            };
            match ask(&device, &request) {
                Ok(key) => return Ok(key),
                Err(e) => refused = e,
            }
        }
        Err(Error::Backend(
            format!("the secure processor gave no derived key: {refused}").into(),
        ))
    }

    /// One `SNP_GET_DERIVED_KEY` request.
    #[allow(unsafe_code)]
    fn ask(
        device: &File,
        request: &KeyRequest,
    ) -> std::result::Result<Zeroizing<[u8; 32]>, String> {
        let mut response = KeyResponse { data: [0; 64] };
        let mut ioctl = GuestRequest {
            // Version 1, which every SNP firmware takes.
            msg_version: 1,
            request: request as *const KeyRequest as u64,
            response: &mut response as *mut KeyResponse as u64,
            exitinfo2: 0,
        };
        // SAFETY: the kernel reads `ioctl` and the request it points to and
        // writes the response it points to and `exitinfo2`. All three are
        // `repr(C)` values with the kernel's layout (the request is at
        // least as large as the kernel's), live and not otherwise borrowed
        // for the whole call, and the file is the guest device.
        let result = unsafe {
            libc::ioctl(
                device.as_raw_fd(),
                SNP_GET_DERIVED_KEY as _,
                &mut ioctl as *mut GuestRequest,
            )
        };
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&response.data[32..]);
        response.data.zeroize();
        if result != 0 {
            let os = io::Error::last_os_error();
            return Err(format!(
                "{os} (firmware error {:#x}, hypervisor error {:#x})",
                ioctl.exitinfo2 as u32,
                (ioctl.exitinfo2 >> 32) as u32
            ));
        }
        let status = u32::from_le_bytes(response.data[..4].try_into().expect("four bytes"));
        if status != 0 {
            return Err(format!("status {status:#x}"));
        }
        Ok(key)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn layouts_match_the_kernels() {
            assert_eq!(size_of::<GuestRequest>(), 32);
            assert_eq!(SNP_GET_DERIVED_KEY, 0xC020_5301);
            assert_eq!(size_of::<KeyRequest>(), 40);
            assert_eq!(size_of::<KeyResponse>(), 64);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod snp {
    use enclaveme_core::{Error, Result};
    use zeroize::Zeroizing;

    pub(super) fn derived_key() -> Result<Zeroizing<[u8; 32]>> {
        Err(Error::Unsupported {
            capability: "derived keys outside Linux",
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
    fn derived_keys_depend_on_the_root_and_the_context() {
        let root = [7u8; 32];
        let key = expand(&root, b"context").unwrap();
        assert_eq!(*key, *expand(&root, b"context").unwrap());
        assert_ne!(*key, *expand(&root, b"other").unwrap());
        assert_ne!(*key, *expand(&[8u8; 32], b"context").unwrap());
        assert_ne!(*key, [0u8; 32]);
    }

    #[test]
    fn tdx_has_no_derived_keys() {
        let cvm = Cvm::with_reports(TeeKind::Tdx, "/nonexistent");
        assert!(matches!(
            cvm.derive_key(b"context"),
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
