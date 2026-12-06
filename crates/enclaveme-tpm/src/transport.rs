//! How commands reach a TPM.

use std::fs::File;
use std::io::{self, Read, Write};

/// The largest command or response this crate handles.
pub const MAX_FRAME: usize = 4096;

/// A connection to a TPM: one command out, one response back.
pub trait Transport: Send {
    /// Sends `command` and writes the response to the start of `response`,
    /// which is [`MAX_FRAME`] bytes long. Returns the response's length.
    fn transact(&mut self, command: &[u8], response: &mut [u8]) -> io::Result<usize>;
}

/// A TPM character device, such as `/dev/tpmrm0` on Linux. The device takes
/// a command in one write and gives the response in one read.
pub(crate) struct Device(pub File);

impl Transport for Device {
    fn transact(&mut self, command: &[u8], response: &mut [u8]) -> io::Result<usize> {
        if self.0.write(command)? != command.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "the TPM device did not take the whole command",
            ));
        }
        self.0.read(response)
    }
}

/// A byte stream carrying bare commands and responses, as the `swtpm`
/// software TPM serves on its data socket.
#[cfg(unix)]
pub(crate) struct Stream<T>(pub T);

#[cfg(unix)]
impl<T: Read + Write + Send> Transport for Stream<T> {
    fn transact(&mut self, command: &[u8], response: &mut [u8]) -> io::Result<usize> {
        const HEADER: usize = 10;
        self.0.write_all(command)?;
        self.0.read_exact(&mut response[..HEADER])?;
        // A response starts with a 2-byte tag and its own 4-byte length.
        let size = u32::from_be_bytes([response[2], response[3], response[4], response[5]]);
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if !(HEADER..=response.len()).contains(&size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the TPM sent a response with an impossible length",
            ));
        }
        self.0.read_exact(&mut response[HEADER..size])?;
        Ok(size)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A stream that answers every command with the same bytes.
    struct Canned(Cursor<Vec<u8>>);

    impl Read for Canned {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Canned {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn answer(bytes: &[u8]) -> io::Result<Vec<u8>> {
        let mut response = [0u8; MAX_FRAME];
        let mut stream = Stream(Canned(Cursor::new(bytes.to_vec())));
        let len = stream.transact(&[], &mut response)?;
        Ok(response[..len].to_vec())
    }

    #[test]
    fn stream_reads_one_response() {
        let one = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0, 0, 0xAA, 0xBB];
        let mut two = one.to_vec();
        two.extend_from_slice(&one);
        assert_eq!(answer(&two).unwrap(), one);
    }

    #[test]
    fn stream_refuses_impossible_lengths() {
        let short = [0x80, 0x01, 0, 0, 0, 9, 0, 0, 0, 0];
        let long = [0x80, 0x01, 0, 0, 0x10, 0x01, 0, 0, 0, 0];
        let huge = [0x80, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0];
        for bad in [&short, &long, &huge] {
            assert_eq!(answer(bad).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        let cut_off = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0, 0, 0xAA];
        assert_eq!(
            answer(&cut_off).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
