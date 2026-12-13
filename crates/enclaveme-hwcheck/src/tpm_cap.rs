//! What the TPM says about itself: its maker, firmware version, and
//! whether its owner hierarchy has a password. The same as
//! `tpm2_getcap properties-fixed`, asked directly so that nothing else
//! has to be installed.

use std::io::{Read, Write};

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
const TPM_CAP_TPM_PROPERTIES: u32 = 6;
pub const PT_FIXED: u32 = 0x100;
pub const PT_PERMANENT: u32 = 0x200;

/// The command asking for up to `count` properties from `first` on.
pub fn command(first: u32, count: u32) -> Vec<u8> {
    let mut command = Vec::with_capacity(22);
    command.extend(TPM_ST_NO_SESSIONS.to_be_bytes());
    command.extend(22u32.to_be_bytes());
    command.extend(TPM_CC_GET_CAPABILITY.to_be_bytes());
    command.extend(TPM_CAP_TPM_PROPERTIES.to_be_bytes());
    command.extend(first.to_be_bytes());
    command.extend(count.to_be_bytes());
    command
}

/// The (property, value) pairs in a response.
pub fn parse(response: &[u8]) -> Result<Vec<(u32, u32)>, String> {
    let u32_at = |at: usize| -> Result<u32, String> {
        response
            .get(at..at + 4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
            .ok_or_else(|| "TPM2_GetCapability: response too short".to_owned())
    };
    let rc = u32_at(6)?;
    if rc != 0 {
        return Err(format!("TPM2_GetCapability: TPM return code {rc:#x}"));
    }
    if u32_at(11)? != TPM_CAP_TPM_PROPERTIES {
        return Err("TPM2_GetCapability: answered about something else".into());
    }
    let count = u32_at(15)? as usize;
    (0..count)
        .map(|i| Ok((u32_at(19 + 8 * i)?, u32_at(23 + 8 * i)?)))
        .collect()
}

/// Sends one command and reads one response.
pub fn exchange(port: &mut (impl Read + Write), command: &[u8]) -> std::io::Result<Vec<u8>> {
    port.write_all(command)?;
    port.flush()?;
    // One large read: a TPM device hands the whole response to the first
    // read. A socket may hand it over in pieces, so keep reading.
    let mut response = Vec::new();
    let mut buffer = vec![0u8; 8192];
    loop {
        let n = port.read(&mut buffer)?;
        if n == 0 {
            return Err(std::io::Error::other("the TPM closed the connection"));
        }
        response.extend_from_slice(&buffer[..n]);
        if response.len() >= 10 {
            let size = u32::from_be_bytes(response[2..6].try_into().unwrap()) as usize;
            if response.len() >= size {
                response.truncate(size);
                return Ok(response);
            }
        }
    }
}

/// Describes the properties for the record.
pub fn describe(properties: &[(u32, u32)]) -> Vec<(String, String)> {
    let get = |p: u32| properties.iter().find(|(k, _)| *k == p).map(|(_, v)| *v);
    let text = |ps: &[u32]| -> String {
        ps.iter()
            .filter_map(|p| get(*p))
            .flat_map(u32::to_be_bytes)
            .filter(|b| b.is_ascii_graphic() || *b == b' ')
            .map(char::from)
            .collect::<String>()
            .trim()
            .to_owned()
    };
    let mut out = Vec::new();
    if get(0x105).is_some() {
        out.push(("manufacturer".into(), text(&[0x105])));
        out.push(("vendor".into(), text(&[0x106, 0x107, 0x108, 0x109])));
    }
    if let (Some(v1), v2) = (get(0x10B), get(0x10C)) {
        out.push((
            "firmware".into(),
            format!(
                "{}.{}.{}.{} ({v1:#010x} {:#010x})",
                v1 >> 16,
                v1 & 0xFFFF,
                v2.unwrap_or(0) >> 16,
                v2.unwrap_or(0) & 0xFFFF,
                v2.unwrap_or(0)
            ),
        ));
    }
    if let (Some(level), Some(revision)) = (get(0x101), get(0x102)) {
        out.push((
            "spec".into(),
            format!(
                "{} level {level} revision {}.{:02}",
                text(&[0x100]),
                revision / 100,
                revision % 100
            ),
        ));
    }
    if let Some(kind) = get(0x10A) {
        out.push(("vendor TPM type".into(), kind.to_string()));
    }
    if let Some(permanent) = get(PT_PERMANENT) {
        out.push((
            "owner password set".into(),
            (permanent & 1 != 0).to_string(),
        ));
        out.push(("in lockout".into(), (permanent & (1 << 9) != 0).to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(pairs: &[(u32, u32)]) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend(0x8001u16.to_be_bytes());
        r.extend((19 + 8 * pairs.len() as u32).to_be_bytes());
        r.extend(0u32.to_be_bytes());
        r.push(0);
        r.extend(TPM_CAP_TPM_PROPERTIES.to_be_bytes());
        r.extend((pairs.len() as u32).to_be_bytes());
        for (k, v) in pairs {
            r.extend(k.to_be_bytes());
            r.extend(v.to_be_bytes());
        }
        r
    }

    #[test]
    fn reads_the_maker_and_firmware() {
        let pairs = [
            (0x100, u32::from_be_bytes(*b"2.0\0")),
            (0x101, 0),
            (0x102, 164),
            (0x105, u32::from_be_bytes(*b"IFX\0")),
            (0x106, u32::from_be_bytes(*b"SLB9")),
            (0x107, u32::from_be_bytes(*b"670\0")),
            (0x10B, 0x0007_0055),
            (0x10C, 0x0000_0001),
            (PT_PERMANENT, 1),
        ];
        let parsed = parse(&response(&pairs)).unwrap();
        assert_eq!(parsed, pairs);
        let described = describe(&parsed);
        let get = |k: &str| described.iter().find(|(n, _)| n == k).unwrap().1.clone();
        assert_eq!(get("manufacturer"), "IFX");
        assert_eq!(get("vendor"), "SLB9670");
        assert!(get("firmware").starts_with("7.85.0.1"));
        assert_eq!(get("spec"), "2.0 level 0 revision 1.64");
        assert_eq!(get("owner password set"), "true");
    }

    #[test]
    fn errors_are_reported() {
        let mut r = response(&[]);
        r[6..10].copy_from_slice(&0x101u32.to_be_bytes());
        assert!(parse(&r).unwrap_err().contains("0x101"));
        assert!(parse(&r[..8]).is_err());
    }

    #[test]
    fn the_command_is_well_formed() {
        let c = command(PT_FIXED, 64);
        assert_eq!(c.len(), 22);
        assert_eq!(&c[6..10], &TPM_CC_GET_CAPABILITY.to_be_bytes());
    }
}
