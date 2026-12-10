//! CTAPHID: CTAP2 messages over USB HID reports (CTAP 2.1, 11.2).

use std::io;

use crate::{Error, Result};

/// The size of a CTAPHID report.
pub const REPORT_LEN: usize = 64;
const BROADCAST: [u8; 4] = [0xff; 4];
const INIT: u8 = 0x86;
const CBOR: u8 = 0x90;
const CANCEL: u8 = 0x91;
const KEEPALIVE: u8 = 0xbb;
const ERROR: u8 = 0xbf;
/// Data in an initialisation packet, and in a continuation packet.
const INIT_DATA: usize = REPORT_LEN - 7;
const CONT_DATA: usize = REPORT_LEN - 5;
/// The most a message can carry: one initialisation packet and 128
/// continuation packets.
const MAX_MESSAGE: usize = INIT_DATA + 128 * CONT_DATA;

/// What a device is doing while it keeps the platform waiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waiting {
    /// Working on the request.
    Processing,
    /// Waiting for someone to touch it.
    Touch,
}

/// A HID device that carries CTAPHID reports, 64 bytes each way.
pub trait Reports: Send {
    /// Sends one report.
    fn write_report(&mut self, report: &[u8; REPORT_LEN]) -> io::Result<()>;
    /// Waits for the next report from the device.
    fn read_report(&mut self) -> io::Result<[u8; REPORT_LEN]>;
}

/// A channel to one authenticator over CTAPHID.
pub(crate) struct Channel<R> {
    reports: R,
    cid: [u8; 4],
}

impl<R: Reports> Channel<R> {
    /// Asks the device for a channel of its own.
    pub(crate) fn open(mut reports: R) -> Result<Self> {
        let nonce = crate::pin::random::<8>()?;
        send(&mut reports, BROADCAST, INIT, &nonce)?;
        loop {
            let (cid, command, payload) = receive(&mut reports, None)?;
            // Answers to other platforms' INITs are skipped.
            if cid == BROADCAST && command == INIT && payload.len() >= 17 && payload[..8] == nonce {
                let cid = payload[8..12].try_into().expect("4 bytes");
                return Ok(Self { reports, cid });
            }
        }
    }

    /// Sends a CTAP2 command (its byte, then its CBOR) and returns the
    /// status byte and the CBOR of the answer. `waiting` is told when the
    /// device says it waits for a touch.
    pub(crate) fn cbor(
        &mut self,
        request: &[u8],
        waiting: &mut dyn FnMut(Waiting),
    ) -> Result<Vec<u8>> {
        send(&mut self.reports, self.cid, CBOR, request)?;
        let mut told = None;
        loop {
            let (cid, command, payload) = receive(&mut self.reports, Some(self.cid))?;
            debug_assert_eq!(cid, self.cid);
            match command {
                CBOR => return Ok(payload),
                KEEPALIVE => {
                    let now = match payload.first() {
                        Some(2) => Waiting::Touch,
                        _ => Waiting::Processing,
                    };
                    if told != Some(now) {
                        told = Some(now);
                        waiting(now);
                    }
                }
                ERROR => {
                    return Err(Error::Transport(payload.first().copied().unwrap_or(0x7f)));
                }
                _ => return Err(Error::Protocol("the device answered with another command")),
            }
        }
    }

    /// Asks the device to stop waiting for a touch.
    #[allow(dead_code)]
    pub(crate) fn cancel(&mut self) -> Result<()> {
        send(&mut self.reports, self.cid, CANCEL, &[])
    }
}

fn send(reports: &mut impl Reports, cid: [u8; 4], command: u8, data: &[u8]) -> Result<()> {
    if data.len() > MAX_MESSAGE {
        return Err(Error::Protocol("the request is too long for CTAPHID"));
    }
    let length = u16::try_from(data.len()).expect("checked");
    let mut report = [0; REPORT_LEN];
    report[..4].copy_from_slice(&cid);
    report[4] = command;
    report[5..7].copy_from_slice(&length.to_be_bytes());
    let first = data.len().min(INIT_DATA);
    report[7..7 + first].copy_from_slice(&data[..first]);
    reports.write_report(&report)?;
    for (sequence, chunk) in data[first..].chunks(CONT_DATA).enumerate() {
        let mut report = [0; REPORT_LEN];
        report[..4].copy_from_slice(&cid);
        report[4] = u8::try_from(sequence).expect("at most 128 packets");
        report[5..5 + chunk.len()].copy_from_slice(chunk);
        reports.write_report(&report)?;
    }
    Ok(())
}

/// Reads one message. With `cid`, packets for other channels are skipped.
fn receive(reports: &mut impl Reports, cid: Option<[u8; 4]>) -> Result<([u8; 4], u8, Vec<u8>)> {
    let ours = |report: &[u8; REPORT_LEN]| cid.is_none_or(|cid| report[..4] == cid);
    let first = loop {
        let report = reports.read_report()?;
        if ours(&report) && report[4] & 0x80 != 0 {
            break report;
        }
    };
    let channel: [u8; 4] = first[..4].try_into().expect("4 bytes");
    let command = first[4];
    let length = usize::from(u16::from_be_bytes([first[5], first[6]]));
    if length > MAX_MESSAGE {
        return Err(Error::Protocol("the device's answer is too long"));
    }
    let mut payload = Vec::with_capacity(length);
    payload.extend_from_slice(&first[7..7 + length.min(INIT_DATA)]);
    let mut sequence = 0u8;
    while payload.len() < length {
        let report = reports.read_report()?;
        if report[..4] != channel {
            continue;
        }
        if report[4] != sequence {
            return Err(Error::Protocol("the device's packets are out of order"));
        }
        sequence += 1;
        let take = (length - payload.len()).min(CONT_DATA);
        payload.extend_from_slice(&report[5..5 + take]);
    }
    Ok((channel, command, payload))
}

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    //! FIDO devices on Linux, through `/dev/hidraw*`.

    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};

    use super::{REPORT_LEN, Reports};

    /// A hidraw device node.
    pub(crate) struct Hidraw(File);

    impl Hidraw {
        pub(crate) fn open(path: &Path) -> io::Result<Self> {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map(Self)
        }
    }

    impl Reports for Hidraw {
        fn write_report(&mut self, report: &[u8; REPORT_LEN]) -> io::Result<()> {
            // Report id 0 first: FIDO devices use unnumbered reports.
            let mut out = [0; REPORT_LEN + 1];
            out[1..].copy_from_slice(report);
            self.0.write_all(&out)
        }

        fn read_report(&mut self) -> io::Result<[u8; REPORT_LEN]> {
            let mut report = [0; REPORT_LEN];
            let read = self.0.read(&mut report)?;
            if read != REPORT_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the device sent a short report",
                ));
            }
            Ok(report)
        }
    }

    /// Whether a HID report descriptor declares the FIDO usage page,
    /// 0xF1D0: the long item `06 D0 F1`.
    pub(crate) fn is_fido(descriptor: &[u8]) -> bool {
        descriptor.windows(3).any(|item| item == [0x06, 0xd0, 0xf1])
    }

    /// The hidraw nodes of FIDO devices, in name order.
    pub(crate) fn devices() -> io::Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        let entries = match fs::read_dir("/sys/class/hidraw") {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(found),
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let descriptor = entry.path().join("device/report_descriptor");
            if fs::read(&descriptor).is_ok_and(|bytes| is_fido(&bytes)) {
                found.push(Path::new("/dev").join(entry.file_name()));
            }
        }
        found.sort();
        Ok(found)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// Reports in a queue: what was written, and what is to be read.
    #[derive(Default)]
    pub(crate) struct Loop {
        pub(crate) written: Vec<[u8; REPORT_LEN]>,
        pub(crate) to_read: VecDeque<[u8; REPORT_LEN]>,
    }

    impl Reports for Loop {
        fn write_report(&mut self, report: &[u8; REPORT_LEN]) -> io::Result<()> {
            self.written.push(*report);
            Ok(())
        }

        fn read_report(&mut self) -> io::Result<[u8; REPORT_LEN]> {
            self.to_read
                .pop_front()
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "nothing more"))
        }
    }

    #[test]
    fn a_long_message_is_split_and_put_back_together() {
        let data: Vec<u8> = (0..300u16).map(|n| n as u8).collect();
        let mut out = Loop::default();
        send(&mut out, [1, 2, 3, 4], CBOR, &data).unwrap();
        // 57 bytes, then 59 a packet: five more packets.
        assert_eq!(out.written.len(), 6);
        assert_eq!(&out.written[0][..7], &[1, 2, 3, 4, 0x90, 0x01, 0x2c]);
        assert_eq!(out.written[3][4], 2);
        // Packets for another channel are skipped on the way back.
        let mut back = Loop::default();
        let mut stray = [0; REPORT_LEN];
        stray[..5].copy_from_slice(&[9, 9, 9, 9, 0x90]);
        back.to_read.push_back(stray);
        back.to_read.extend(out.written.iter().copied());
        let (cid, command, payload) = receive(&mut back, Some([1, 2, 3, 4])).unwrap();
        assert_eq!((cid, command, payload), ([1, 2, 3, 4], CBOR, data));
    }

    #[test]
    fn packets_out_of_order_are_refused() {
        let mut out = Loop::default();
        send(&mut out, [1, 2, 3, 4], CBOR, &[7; 200]).unwrap();
        out.written.swap(1, 2);
        let mut back = Loop {
            to_read: out.written.into_iter().collect(),
            ..Loop::default()
        };
        assert!(receive(&mut back, Some([1, 2, 3, 4])).is_err());
    }

    #[test]
    fn keepalives_are_told_once_and_errors_come_back() {
        let mut device = Loop::default();
        let mut keepalive = [0; REPORT_LEN];
        keepalive[..8].copy_from_slice(&[1, 2, 3, 4, KEEPALIVE, 0, 1, 2]);
        device.to_read.extend([keepalive, keepalive]);
        let mut answer = [0; REPORT_LEN];
        answer[..8].copy_from_slice(&[1, 2, 3, 4, CBOR, 0, 1, 0]);
        device.to_read.push_back(answer);
        let mut channel = Channel {
            reports: device,
            cid: [1, 2, 3, 4],
        };
        let mut told = Vec::new();
        let payload = channel
            .cbor(&[4], &mut |waiting| told.push(waiting))
            .unwrap();
        assert_eq!((payload, told), (vec![0], vec![Waiting::Touch]));

        let mut error = [0; REPORT_LEN];
        error[..8].copy_from_slice(&[1, 2, 3, 4, ERROR, 0, 1, 6]);
        channel.reports.to_read.push_back(error);
        assert!(matches!(
            channel.cbor(&[4], &mut |_| {}),
            Err(Error::Transport(6))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_fido_usage_page_is_recognised() {
        // The start of a YubiKey's FIDO interface descriptor.
        assert!(linux::is_fido(&[0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01]));
        // A keyboard's.
        assert!(!linux::is_fido(&[0x05, 0x01, 0x09, 0x06, 0xa1, 0x01]));
    }
}
