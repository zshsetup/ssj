//! The output of a session without a terminal: the standard output and the standard error of the
//! program, as records in the one output stream of the session.
//!
//! A record is `channel:u8 | length:u32 | data`, with the length big endian. The output stream
//! resumes at byte offsets like the one of a terminal, so a connection may end in the middle of a
//! record. The [`Parser`] keeps its place across connections.

/// Bytes in front of the data of a record.
pub const HEADER_LEN: usize = 5;
/// Largest data of one record.
pub const MAX_RECORD_DATA: usize = 1 << 20;

/// Output channel of a program without a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Stdout,
    Stderr,
}

impl Channel {
    fn byte(self) -> u8 {
        match self {
            Self::Stdout => 1,
            Self::Stderr => 2,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Stdout),
            2 => Some(Self::Stderr),
            _ => None,
        }
    }
}

/// Failure to read the records: a channel or a length that no server writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadRecord;

/// Appends a record of `data` on `channel` to `out`. Empty data and data above
/// [`MAX_RECORD_DATA`] are refused, and `out` is left unchanged.
pub fn encode(channel: Channel, data: &[u8], out: &mut Vec<u8>) -> Result<(), BadRecord> {
    if data.is_empty() || data.len() > MAX_RECORD_DATA {
        return Err(BadRecord);
    }
    out.push(channel.byte());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Reader of records from pieces of the output stream, which may cut records anywhere.
#[derive(Clone, Debug)]
pub struct Parser {
    header: [u8; HEADER_LEN],
    /// Bytes of the header read so far.
    have: usize,
    channel: Channel,
    /// Data bytes of the current record still to come.
    left: usize,
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Parser {
    pub fn new() -> Self {
        Self {
            header: [0; HEADER_LEN],
            have: 0,
            channel: Channel::Stdout,
            left: 0,
        }
    }

    /// Hands the data in `bytes` to `sink`, in order and with its channel. A record that `bytes`
    /// cuts continues with the next call.
    pub fn feed<'a>(
        &mut self,
        mut bytes: &'a [u8],
        mut sink: impl FnMut(Channel, &'a [u8]),
    ) -> Result<(), BadRecord> {
        while !bytes.is_empty() {
            if self.left > 0 {
                let take = self.left.min(bytes.len());
                sink(self.channel, &bytes[..take]);
                self.left -= take;
                bytes = &bytes[take..];
                continue;
            }
            let take = (HEADER_LEN - self.have).min(bytes.len());
            self.header[self.have..self.have + take].copy_from_slice(&bytes[..take]);
            self.have += take;
            bytes = &bytes[take..];
            if self.have < HEADER_LEN {
                break;
            }
            self.have = 0;
            self.channel = Channel::from_byte(self.header[0]).ok_or(BadRecord)?;
            let len = u32::from_be_bytes(self.header[1..].try_into().expect("four bytes"));
            let len = len as usize;
            if len == 0 || len > MAX_RECORD_DATA {
                return Err(BadRecord);
            }
            self.left = len;
        }
        Ok(())
    }

    /// Whether the stream stands between two records.
    pub fn at_boundary(&self) -> bool {
        self.left == 0 && self.have == 0
    }
}
