use crate::TeeKind;

/// Whose protection a place for computation relies on. Ordered: a later
/// level is at least as good as an earlier one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Level {
    /// An ordinary process. Nothing is protected and nothing can be proved.
    #[default]
    None,
    /// Protected from everything else on the machine, but not from the
    /// operator's own hypervisor, which also signs the evidence. Nitro
    /// Enclaves, VBS enclaves.
    Operator,
    /// Protected by the CPU from the host, the hypervisor and the machine's
    /// operator; the CPU maker's keys sign the evidence. SEV-SNP, TDX, SGX.
    Hardware,
}

/// The two things that can be asked of a place where something is computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Axis {
    /// Who could have read the inputs, keys and intermediate data.
    Confidentiality,
    /// Who vouches that the output came from the stated code and input.
    Integrity,
}

/// A place's level on each axis.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Levels {
    /// Where the secrets are held.
    pub confidentiality: Level,
    /// The integrity of a result presented from here.
    pub integrity: Level,
}

impl Levels {
    /// The same level on both axes.
    pub const fn both(level: Level) -> Self {
        Levels {
            confidentiality: level,
            integrity: level,
        }
    }

    /// The level on one axis.
    pub const fn on(self, axis: Axis) -> Level {
        match axis {
            Axis::Confidentiality => self.confidentiality,
            Axis::Integrity => self.integrity,
        }
    }
}

impl TeeKind {
    /// What this kind of TEE offers when nothing lowers it. A debug launch,
    /// stale firmware or an unattested device lowers it, which only a
    /// verifier looking at the evidence can tell.
    pub const fn levels(self) -> Levels {
        match self {
            TeeKind::SevSnp | TeeKind::Tdx | TeeKind::Sgx => Levels::both(Level::Hardware),
            TeeKind::Nitro => Levels::both(Level::Operator),
        }
    }
}
