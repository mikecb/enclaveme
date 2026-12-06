/// Where a private key lives while it is stored and while it is in use.
///
/// Every key reports one of these; nothing is described as "hardware-bound"
/// without saying which kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Protection {
    /// Only ever inside the hardware; non-exportable.
    HardwareNative,
    /// Split across virtual-enclave parties, even while in use.
    Threshold,
    /// In the memory of an attested compute enclave.
    TeeMemory,
    /// Protected at rest by a hardware key, but in this process's memory
    /// while in use.
    HardwareSealed,
    /// Split across virtual-enclave parties at rest; reassembled in one place
    /// while in use.
    SharedAtRest,
    /// Process memory and plain storage. Development and CI only.
    Software,
}

impl Protection {
    /// Position on the protection ladder; higher is better.
    ///
    /// [`Protection::HardwareSealed`] and [`Protection::SharedAtRest`] share a
    /// rank: both protect the key at rest and expose it in one machine's
    /// memory during use.
    pub const fn rank(self) -> u8 {
        match self {
            Protection::HardwareNative => 4,
            Protection::Threshold => 3,
            Protection::TeeMemory => 2,
            Protection::HardwareSealed | Protection::SharedAtRest => 1,
            Protection::Software => 0,
        }
    }

    /// Whether this protection is at least as strong as `minimum`.
    pub const fn at_least(self, minimum: Protection) -> bool {
        self.rank() >= minimum.rank()
    }

    pub(crate) const fn id(self) -> u8 {
        match self {
            Protection::HardwareNative => 1,
            Protection::Threshold => 2,
            Protection::TeeMemory => 3,
            Protection::HardwareSealed => 4,
            Protection::SharedAtRest => 5,
            Protection::Software => 6,
        }
    }

    pub(crate) const fn from_id(id: u8) -> Option<Self> {
        Some(match id {
            1 => Protection::HardwareNative,
            2 => Protection::Threshold,
            3 => Protection::TeeMemory,
            4 => Protection::HardwareSealed,
            5 => Protection::SharedAtRest,
            6 => Protection::Software,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Protection::*;

    #[test]
    fn ladder_order() {
        assert!(HardwareNative.at_least(Threshold));
        assert!(Threshold.at_least(TeeMemory));
        assert!(TeeMemory.at_least(HardwareSealed));
        assert!(HardwareSealed.at_least(Software));
        assert!(!Software.at_least(HardwareSealed));
        assert!(!HardwareSealed.at_least(TeeMemory));
        assert!(SharedAtRest.at_least(HardwareSealed));
        assert!(HardwareSealed.at_least(SharedAtRest));
    }

    #[test]
    fn ids_round_trip() {
        for p in [
            HardwareNative,
            Threshold,
            TeeMemory,
            HardwareSealed,
            SharedAtRest,
            Software,
        ] {
            assert_eq!(super::Protection::from_id(p.id()), Some(p));
        }
        assert_eq!(super::Protection::from_id(0), None);
    }
}
