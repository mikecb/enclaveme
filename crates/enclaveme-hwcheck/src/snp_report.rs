//! Reading the parts of an SEV-SNP attestation report that the verifier
//! does not report, for the record: which key signed it, the processor,
//! the firmware versions, and where AMD publishes the chip's certificate.
//!
//! Offsets from AMD's SEV-SNP firmware ABI specification, table
//! "ATTESTATION_REPORT Structure".

use crate::run::hex;

pub const REPORT_LEN: usize = 0x4A0;

/// The fields of one report, read without checking anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fields {
    pub version: u32,
    pub vmpl: u32,
    pub policy: u64,
    pub signing_key: SigningKey,
    pub chip_key_masked: bool,
    pub measurement: Vec<u8>,
    pub host_data: Vec<u8>,
    pub chip_id: Vec<u8>,
    pub reported_tcb: [u8; 8],
    pub current_tcb: [u8; 8],
    pub committed_tcb: [u8; 8],
    pub launch_tcb: [u8; 8],
    /// Processor family, model and stepping; only in version 3 and later.
    pub cpuid: Option<(u8, u8, u8)>,
}

/// Which key signed a report: bits 4:2 at 0x48.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningKey {
    /// The chip's own key, which AMD certifies per chip.
    Vcek,
    /// A key AMD certified for a cloud provider.
    Vlek,
    /// The report is not signed.
    None,
    Other(u32),
}

/// An AMD processor generation, as AMD's key server names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Product {
    Milan,
    Genoa,
    Turin,
}

impl Product {
    pub fn name(self) -> &'static str {
        match self {
            Product::Milan => "Milan",
            Product::Genoa => "Genoa",
            Product::Turin => "Turin",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Product::Milan, Product::Genoa, Product::Turin]
            .into_iter()
            .find(|p| p.name().eq_ignore_ascii_case(name))
    }

    /// From the processor family and model in a version 3 report.
    pub fn from_cpuid(family: u8, model: u8) -> Option<Self> {
        match (family, model) {
            (0x19, 0x00..=0x0F) => Some(Product::Milan),
            (0x19, 0x10..=0x1F | 0xA0..=0xAF) => Some(Product::Genoa),
            (0x1A, 0x00..=0x11) => Some(Product::Turin),
            _ => None,
        }
    }
}

/// The parts of a TCB version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcb {
    /// Turin only.
    pub fmc: Option<u8>,
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

impl Tcb {
    /// Milan and Genoa: bootloader, TEE, four reserved, SNP, microcode.
    /// Turin: FMC, bootloader, TEE, SNP, three reserved, microcode.
    pub fn read(raw: &[u8; 8], product: Product) -> Self {
        match product {
            Product::Turin => Tcb {
                fmc: Some(raw[0]),
                bootloader: raw[1],
                tee: raw[2],
                snp: raw[3],
                microcode: raw[7],
            },
            Product::Milan | Product::Genoa => Tcb {
                fmc: None,
                bootloader: raw[0],
                tee: raw[1],
                snp: raw[6],
                microcode: raw[7],
            },
        }
    }
}

impl std::fmt::Display for Tcb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(fmc) = self.fmc {
            write!(f, "fmc {fmc} ")?;
        }
        write!(
            f,
            "bootloader {} tee {} snp {} microcode {}",
            self.bootloader, self.tee, self.snp, self.microcode
        )
    }
}

impl Fields {
    pub fn read(report: &[u8]) -> Result<Self, String> {
        if report.len() != REPORT_LEN {
            return Err(format!(
                "an SEV-SNP report is {REPORT_LEN} bytes, this is {}",
                report.len()
            ));
        }
        let u32_at = |at: usize| u32::from_le_bytes(report[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_le_bytes(report[at..at + 8].try_into().unwrap());
        let tcb_at = |at: usize| -> [u8; 8] { report[at..at + 8].try_into().unwrap() };
        let version = u32_at(0x00);
        let flags = u32_at(0x48);
        Ok(Fields {
            version,
            vmpl: u32_at(0x30),
            policy: u64_at(0x08),
            signing_key: match (flags >> 2) & 0x7 {
                0 => SigningKey::Vcek,
                1 => SigningKey::Vlek,
                7 => SigningKey::None,
                other => SigningKey::Other(other),
            },
            chip_key_masked: flags & 0x2 != 0,
            measurement: report[0x90..0xC0].to_vec(),
            host_data: report[0xC0..0xE0].to_vec(),
            chip_id: report[0x1A0..0x1E0].to_vec(),
            current_tcb: tcb_at(0x38),
            reported_tcb: tcb_at(0x180),
            committed_tcb: tcb_at(0x1E0),
            launch_tcb: tcb_at(0x1F8),
            cpuid: (version >= 3).then(|| (report[0x188], report[0x189], report[0x18A])),
        })
    }

    pub fn product(&self) -> Option<Product> {
        self.cpuid
            .and_then(|(family, model, _)| Product::from_cpuid(family, model))
    }

    pub fn debug(&self) -> bool {
        self.policy & (1 << 19) != 0
    }

    /// Where AMD's key server publishes the certificate of the chip key
    /// (VCEK) that signed a report with this chip id and reported TCB.
    pub fn vcek_url(&self, product: Product) -> Result<String, String> {
        if self.chip_id.iter().all(|&byte| byte == 0) {
            return Err(
                "the chip id is hidden (MASK_CHIP_ID), so AMD's key server cannot be asked".into(),
            );
        }
        let tcb = Tcb::read(&self.reported_tcb, product);
        // Turin's key server takes the first 8 bytes of the chip id.
        let hwid = match product {
            Product::Turin => hex(&self.chip_id[..8]),
            Product::Milan | Product::Genoa => hex(&self.chip_id),
        };
        let mut url = format!(
            "https://kdsintf.amd.com/vcek/v1/{}/{hwid}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
            product.name(),
            tcb.bootloader,
            tcb.tee,
            tcb.snp,
            tcb.microcode
        );
        if let Some(fmc) = tcb.fmc {
            url.push_str(&format!("&fmcSPL={fmc}"));
        }
        Ok(url)
    }
}

/// One entry of the certificate table the host hands a guest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableEntry {
    pub guid: String,
    pub name: &'static str,
    pub len: usize,
}

/// The GUIDs of the GHCB specification's certificate table.
const KNOWN: [(&str, &str); 4] = [
    ("63da758d-e664-4564-adc5-f4b93be8accd", "VCEK"),
    ("a8074bc2-a25a-483e-aae6-39c045a0b8a1", "VLEK"),
    ("4ab7b379-bbac-4fe4-a02f-05aef327c782", "ASK"),
    ("c0b406a4-a803-4952-9743-3fb6014cd0ae", "ARK"),
];

/// Lists a certificate table: entries of a 16-byte GUID, a 4-byte offset
/// and a 4-byte length, ended by an all-zero entry.
pub fn certificate_table(table: &[u8]) -> Vec<TableEntry> {
    let mut entries = Vec::new();
    for entry in table.as_chunks::<24>().0 {
        let guid: [u8; 16] = entry[..16].try_into().unwrap();
        if guid.iter().all(|&byte| byte == 0) {
            break;
        }
        let len = u32::from_le_bytes(entry[20..24].try_into().unwrap()) as usize;
        // The kernel writes GUIDs in the mixed-endian form of a guid_t;
        // the other byte order is accepted too, in case a host differs.
        let (mixed, plain) = (guid_text(&guid, true), guid_text(&guid, false));
        let found = KNOWN
            .iter()
            .find(|(known, _)| *known == mixed || *known == plain);
        entries.push(TableEntry {
            guid: found.map_or(mixed, |(known, _)| (*known).to_owned()),
            name: found.map_or("unknown", |(_, name)| name),
            len,
        });
    }
    entries
}

fn guid_text(b: &[u8; 16], mixed: bool) -> String {
    let mut bytes = *b;
    if mixed {
        bytes[0..4].reverse();
        bytes[4..6].reverse();
        bytes[6..8].reverse();
    }
    format!(
        "{}-{}-{}-{}-{}",
        hex(&bytes[0..4]),
        hex(&bytes[4..6]),
        hex(&bytes[6..8]),
        hex(&bytes[8..10]),
        hex(&bytes[10..16])
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A genuine report from an AMD Milan machine: see the README of
    /// enclaveme-verify's test data.
    const GENUINE: &[u8] = include_bytes!("../../enclaveme-verify/tests/data/snp/attestation.bin");

    #[test]
    fn reads_a_genuine_report() {
        let fields = Fields::read(GENUINE).unwrap();
        assert!((2..=5).contains(&fields.version));
        assert_eq!(fields.signing_key, SigningKey::Vcek);
        assert!(fields.debug(), "that VM was launched with debugging on");
        assert_eq!(fields.measurement.len(), 48);
        let url = fields.vcek_url(Product::Milan).unwrap();
        assert!(url.starts_with(&format!(
            "https://kdsintf.amd.com/vcek/v1/Milan/{}?blSPL=",
            hex(&fields.chip_id)
        )));
    }

    #[test]
    fn short_reports_are_refused() {
        assert!(Fields::read(&GENUINE[..100]).is_err());
    }

    #[test]
    fn tcb_layouts_differ_by_generation() {
        let raw = [1, 2, 3, 4, 5, 6, 7, 8];
        let milan = Tcb::read(&raw, Product::Milan);
        assert_eq!(
            (milan.bootloader, milan.tee, milan.snp, milan.microcode),
            (1, 2, 7, 8)
        );
        assert_eq!(milan.fmc, None);
        let turin = Tcb::read(&raw, Product::Turin);
        assert_eq!(turin.fmc, Some(1));
        assert_eq!(
            (turin.bootloader, turin.tee, turin.snp, turin.microcode),
            (2, 3, 4, 8)
        );
    }

    #[test]
    fn processors_are_named() {
        assert_eq!(Product::from_cpuid(0x19, 0x01), Some(Product::Milan));
        assert_eq!(Product::from_cpuid(0x19, 0x11), Some(Product::Genoa));
        assert_eq!(Product::from_cpuid(0x1A, 0x02), Some(Product::Turin));
        assert_eq!(Product::from_cpuid(0x17, 0x31), None);
        assert_eq!(Product::from_name("milan"), Some(Product::Milan));
    }

    #[test]
    fn hidden_chips_have_no_url() {
        let mut fields = Fields::read(GENUINE).unwrap();
        fields.chip_id = vec![0; 64];
        assert!(fields.vcek_url(Product::Milan).is_err());
    }

    #[test]
    fn certificate_tables_are_listed() {
        // A VCEK entry in the kernel's byte order, then the terminator.
        let mut table = vec![
            0x8d, 0x75, 0xda, 0x63, 0x64, 0xe6, 0x64, 0x45, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8,
            0xac, 0xcd,
        ];
        table.extend(48u32.to_le_bytes());
        table.extend(1300u32.to_le_bytes());
        table.extend([0; 24]);
        let entries = certificate_table(&table);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "VCEK");
        assert_eq!(entries[0].len, 1300);
        assert!(certificate_table(&[0; 24]).is_empty());
    }
}
