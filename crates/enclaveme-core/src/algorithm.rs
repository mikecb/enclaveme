/// Signature algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigAlgorithm {
    /// ML-DSA-87 (FIPS 204). The default.
    MlDsa87,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// ECDSA P-256 held in hardware. A fallback for when a non-exportable
    /// hardware key is strictly required and the hardware offers nothing
    /// better. Not post-quantum.
    LegacyP256HardwareOnly,
}

/// Key-encapsulation algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KemAlgorithm {
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024,
    /// ML-KEM-768 (FIPS 203).
    MlKem768,
    /// P-384 + ML-KEM-1024 hybrid.
    HybridP384MlKem1024,
    /// P-256 + ML-KEM-768 hybrid, for hardware limited to P-256.
    HybridP256MlKem768,
    /// X25519 + ML-KEM-768 hybrid (X-Wing), for interoperability.
    HybridX25519MlKem768,
}

/// Any supported algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// A signature algorithm.
    Sig(SigAlgorithm),
    /// A key-encapsulation algorithm.
    Kem(KemAlgorithm),
}

impl SigAlgorithm {
    /// Stable human-readable name.
    pub const fn name(self) -> &'static str {
        match self {
            SigAlgorithm::MlDsa87 => "ML-DSA-87",
            SigAlgorithm::MlDsa65 => "ML-DSA-65",
            SigAlgorithm::LegacyP256HardwareOnly => "ECDSA-P256 (legacy, hardware only)",
        }
    }
}

impl KemAlgorithm {
    /// Stable human-readable name.
    pub const fn name(self) -> &'static str {
        match self {
            KemAlgorithm::MlKem1024 => "ML-KEM-1024",
            KemAlgorithm::MlKem768 => "ML-KEM-768",
            KemAlgorithm::HybridP384MlKem1024 => "P-384 + ML-KEM-1024",
            KemAlgorithm::HybridP256MlKem768 => "P-256 + ML-KEM-768",
            KemAlgorithm::HybridX25519MlKem768 => "X25519 + ML-KEM-768",
        }
    }
}

impl Algorithm {
    /// Stable human-readable name.
    pub const fn name(self) -> &'static str {
        match self {
            Algorithm::Sig(a) => a.name(),
            Algorithm::Kem(a) => a.name(),
        }
    }

    /// Stable numeric identifier used in stored key records. Never reused.
    pub const fn id(self) -> u16 {
        match self {
            Algorithm::Sig(SigAlgorithm::MlDsa87) => 0x0101,
            Algorithm::Sig(SigAlgorithm::MlDsa65) => 0x0102,
            Algorithm::Sig(SigAlgorithm::LegacyP256HardwareOnly) => 0x01f0,
            Algorithm::Kem(KemAlgorithm::MlKem1024) => 0x0201,
            Algorithm::Kem(KemAlgorithm::MlKem768) => 0x0202,
            Algorithm::Kem(KemAlgorithm::HybridP384MlKem1024) => 0x0211,
            Algorithm::Kem(KemAlgorithm::HybridP256MlKem768) => 0x0212,
            Algorithm::Kem(KemAlgorithm::HybridX25519MlKem768) => 0x0213,
        }
    }

    /// Inverse of [`Algorithm::id`].
    pub const fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            0x0101 => Algorithm::Sig(SigAlgorithm::MlDsa87),
            0x0102 => Algorithm::Sig(SigAlgorithm::MlDsa65),
            0x01f0 => Algorithm::Sig(SigAlgorithm::LegacyP256HardwareOnly),
            0x0201 => Algorithm::Kem(KemAlgorithm::MlKem1024),
            0x0202 => Algorithm::Kem(KemAlgorithm::MlKem768),
            0x0211 => Algorithm::Kem(KemAlgorithm::HybridP384MlKem1024),
            0x0212 => Algorithm::Kem(KemAlgorithm::HybridP256MlKem768),
            0x0213 => Algorithm::Kem(KemAlgorithm::HybridX25519MlKem768),
            _ => return None,
        })
    }
}

impl From<SigAlgorithm> for Algorithm {
    fn from(a: SigAlgorithm) -> Self {
        Algorithm::Sig(a)
    }
}

impl From<KemAlgorithm> for Algorithm {
    fn from(a: KemAlgorithm) -> Self {
        Algorithm::Kem(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Algorithm; 8] = [
        Algorithm::Sig(SigAlgorithm::MlDsa87),
        Algorithm::Sig(SigAlgorithm::MlDsa65),
        Algorithm::Sig(SigAlgorithm::LegacyP256HardwareOnly),
        Algorithm::Kem(KemAlgorithm::MlKem1024),
        Algorithm::Kem(KemAlgorithm::MlKem768),
        Algorithm::Kem(KemAlgorithm::HybridP384MlKem1024),
        Algorithm::Kem(KemAlgorithm::HybridP256MlKem768),
        Algorithm::Kem(KemAlgorithm::HybridX25519MlKem768),
    ];

    #[test]
    fn ids_round_trip_and_are_unique() {
        for (i, a) in ALL.iter().enumerate() {
            assert_eq!(Algorithm::from_id(a.id()), Some(*a));
            for b in &ALL[i + 1..] {
                assert_ne!(a.id(), b.id());
            }
        }
        assert_eq!(Algorithm::from_id(0), None);
    }
}
