//! The protocol of the control socket of `ssh` (`ControlMaster`, `-M`, and `-O`), as
//! `PROTOCOL.mux` of OpenSSH describes it, so that an `ssj` master answers any `ssh` that asks
//! it. This part has no IO: it turns packets into messages and back.
//!
//! A packet is `uint32 length | uint32 type | body`, in the formats of the ssh wire: integers big
//! endian, a string a `uint32` length and its bytes, and a flag a `uint32`.

/// The version of the protocol that `ssh` speaks and asks for.
pub const VERSION: u32 = 4;
/// Longest packet that is taken, as the `sshbuf` of `ssh` limits it.
pub const MAX_PACKET: usize = 256 * 1024;
/// The extension of the hello of an `ssj` master, by which `ssj` knows one. `ssh` skips an
/// extension that it does not know.
pub const SSJ_EXTENSION: &str = "ssj-master@ssj";
/// The port of a forward whose host is the path of a Unix socket.
pub const UNIX_PORT: u32 = 0xffff_fffe;

const MSG_HELLO: u32 = 0x0000_0001;
const C_NEW_SESSION: u32 = 0x1000_0002;
const C_ALIVE_CHECK: u32 = 0x1000_0004;
const C_TERMINATE: u32 = 0x1000_0005;
const C_OPEN_FWD: u32 = 0x1000_0006;
const C_CLOSE_FWD: u32 = 0x1000_0007;
const C_NEW_STDIO_FWD: u32 = 0x1000_0008;
const C_STOP_LISTENING: u32 = 0x1000_0009;
const C_EXT_INFO: u32 = 0x2000_0001;
const S_OK: u32 = 0x8000_0001;
const S_PERMISSION_DENIED: u32 = 0x8000_0002;
const S_FAILURE: u32 = 0x8000_0003;
const S_EXIT_MESSAGE: u32 = 0x8000_0004;
const S_ALIVE: u32 = 0x8000_0005;
const S_SESSION_OPENED: u32 = 0x8000_0006;
const S_REMOTE_PORT: u32 = 0x8000_0007;
const S_EXT_INFO: u32 = 0x9000_0001;
/// The extension of `-O conninfo` and `-O chaninfo`.
const INFO_EXTENSION: &str = "info";

/// The kind of a forward of `-O forward` and `-O cancel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

/// Container for a forward as a request carries it. A port of [`UNIX_PORT`] makes the host the
/// path of a socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forward {
    pub kind: ForwardKind,
    pub listen_host: String,
    pub listen_port: u32,
    pub connect_host: String,
    pub connect_port: u32,
}

/// A request of a client of the master.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Hello {
        version: u32,
    },
    /// A session that the master runs for the client, on the descriptors that follow.
    NewSession {
        id: u32,
        tty: bool,
        subsystem: bool,
        term: String,
        command: String,
        env: Vec<String>,
    },
    AliveCheck {
        id: u32,
    },
    Terminate {
        id: u32,
    },
    OpenForward {
        id: u32,
        forward: Forward,
    },
    CloseForward {
        id: u32,
        forward: Forward,
    },
    NewStdioForward {
        id: u32,
        host: String,
        port: u32,
    },
    StopListening {
        id: u32,
    },
    /// `-O conninfo` (`connection`) and `-O chaninfo` (`channels`), of the `info` extension.
    Info {
        id: u32,
        name: String,
    },
    /// A request that this master does not know, such as `MUX_C_PROXY`, which is answered with
    /// a failure.
    Other {
        kind: u32,
        id: u32,
    },
}

/// An answer of the master.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Hello,
    Ok {
        id: u32,
    },
    PermissionDenied {
        id: u32,
        reason: String,
    },
    Failure {
        id: u32,
        reason: String,
    },
    ExitMessage {
        session: u32,
        status: u32,
    },
    Alive {
        id: u32,
        pid: u32,
    },
    SessionOpened {
        id: u32,
        session: u32,
    },
    RemotePort {
        id: u32,
        port: u32,
    },
    /// The answer to [`Request::Info`]: whether the master knows the name, and the text, which
    /// `ssh` prints as it is.
    Info {
        id: u32,
        known: bool,
        text: String,
    },
}

/// A packet that does not follow the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// Returns the body of the first packet in `buf` and how many bytes it took, or `None` while the
/// packet is incomplete.
pub fn take_packet(buf: &[u8]) -> Result<Option<(&[u8], usize)>, Malformed> {
    let Some(length) = buf.get(..4) else {
        return Ok(None);
    };
    let length = u32::from_be_bytes(length.try_into().expect("four bytes")) as usize;
    if !(4..=MAX_PACKET).contains(&length) {
        return Err(Malformed);
    }
    Ok(buf.get(4..4 + length).map(|body| (body, 4 + length)))
}

/// Reads the body of a packet of a client.
pub fn parse_request(body: &[u8]) -> Result<Request, Malformed> {
    let mut r = Reader(body);
    let kind = r.u32()?;
    if kind == MSG_HELLO {
        // the extensions that may follow are not used.
        return Ok(Request::Hello { version: r.u32()? });
    }
    let id = r.u32()?;
    let request = match kind {
        C_NEW_SESSION => {
            r.string()?;
            let tty = r.flag()?;
            let (_x11, _agent) = (r.flag()?, r.flag()?);
            let subsystem = r.flag()?;
            let _escape = r.u32()?;
            let term = r.text()?;
            let command = r.text()?;
            let mut env = Vec::new();
            while !r.0.is_empty() {
                env.push(r.text()?);
            }
            Request::NewSession {
                id,
                tty,
                subsystem,
                term,
                command,
                env,
            }
        }
        C_ALIVE_CHECK => Request::AliveCheck { id },
        C_TERMINATE => Request::Terminate { id },
        C_OPEN_FWD | C_CLOSE_FWD => {
            let kind_of = match r.u32()? {
                1 => ForwardKind::Local,
                2 => ForwardKind::Remote,
                3 => ForwardKind::Dynamic,
                _ => return Err(Malformed),
            };
            let forward = Forward {
                kind: kind_of,
                listen_host: r.text()?,
                listen_port: r.u32()?,
                connect_host: r.text()?,
                connect_port: r.u32()?,
            };
            if kind == C_OPEN_FWD {
                Request::OpenForward { id, forward }
            } else {
                Request::CloseForward { id, forward }
            }
        }
        C_NEW_STDIO_FWD => {
            r.string()?;
            let host = r.text()?;
            // the port comes as a number, not as the string that the document says.
            let port = r.u32()?;
            Request::NewStdioForward { id, host, port }
        }
        C_STOP_LISTENING => Request::StopListening { id },
        C_EXT_INFO => Request::Info {
            id,
            name: r.text()?,
        },
        kind => return Ok(Request::Other { kind, id }),
    };
    Ok(request)
}

/// Whether the body of a hello of a master names the extension of `ssj`.
pub fn is_ssj_hello(body: &[u8]) -> bool {
    let mut r = Reader(body);
    if r.u32() != Ok(MSG_HELLO) || r.u32().is_err() {
        return false;
    }
    while !r.0.is_empty() {
        let Ok(name) = r.string() else {
            return false;
        };
        let ours = name == SSJ_EXTENSION.as_bytes();
        if r.string().is_err() {
            return false;
        }
        if ours {
            return true;
        }
    }
    false
}

/// Writes the packet of an answer, with its length.
pub fn encode_reply(reply: &Reply) -> Vec<u8> {
    let mut w = Writer(Vec::new());
    match reply {
        Reply::Hello => w
            .u32(MSG_HELLO)
            .u32(VERSION)
            .string(INFO_EXTENSION.as_bytes())
            .string(b"")
            .string(SSJ_EXTENSION.as_bytes())
            .string(b""),
        Reply::Ok { id } => w.u32(S_OK).u32(*id),
        Reply::PermissionDenied { id, reason } => w
            .u32(S_PERMISSION_DENIED)
            .u32(*id)
            .string(reason.as_bytes()),
        Reply::Failure { id, reason } => w.u32(S_FAILURE).u32(*id).string(reason.as_bytes()),
        Reply::ExitMessage { session, status } => w.u32(S_EXIT_MESSAGE).u32(*session).u32(*status),
        Reply::Alive { id, pid } => w.u32(S_ALIVE).u32(*id).u32(*pid),
        Reply::SessionOpened { id, session } => w.u32(S_SESSION_OPENED).u32(*id).u32(*session),
        Reply::RemotePort { id, port } => w.u32(S_REMOTE_PORT).u32(*id).u32(*port),
        Reply::Info { id, known, text } => w
            .u32(S_EXT_INFO)
            .u32(*id)
            .u32((*known).into())
            .string(text.as_bytes()),
    };
    let body = w.0;
    let mut packet = u32::try_from(body.len())
        .expect("small")
        .to_be_bytes()
        .to_vec();
    packet.extend(body);
    packet
}

/// Writes the packet of a request, as `ssh` sends it, for tests of a master.
pub fn encode_request(request: &Request) -> Vec<u8> {
    let mut w = Writer(Vec::new());
    let forward = |w: &mut Writer, kind: u32, id: u32, forward: &Forward| {
        let kind_of = match forward.kind {
            ForwardKind::Local => 1,
            ForwardKind::Remote => 2,
            ForwardKind::Dynamic => 3,
        };
        w.u32(kind)
            .u32(id)
            .u32(kind_of)
            .string(forward.listen_host.as_bytes())
            .u32(forward.listen_port)
            .string(forward.connect_host.as_bytes())
            .u32(forward.connect_port);
    };
    match request {
        Request::Hello { version } => {
            w.u32(MSG_HELLO).u32(*version);
        }
        Request::NewSession {
            id,
            tty,
            subsystem,
            term,
            command,
            env,
        } => {
            w.u32(C_NEW_SESSION)
                .u32(*id)
                .string(b"")
                .u32((*tty).into())
                .u32(0)
                .u32(0)
                .u32((*subsystem).into())
                .u32(0xffff_ffff)
                .string(term.as_bytes())
                .string(command.as_bytes());
            for var in env {
                w.string(var.as_bytes());
            }
        }
        Request::AliveCheck { id } => {
            w.u32(C_ALIVE_CHECK).u32(*id);
        }
        Request::Terminate { id } => {
            w.u32(C_TERMINATE).u32(*id);
        }
        Request::OpenForward { id, forward: f } => forward(&mut w, C_OPEN_FWD, *id, f),
        Request::CloseForward { id, forward: f } => forward(&mut w, C_CLOSE_FWD, *id, f),
        Request::NewStdioForward { id, host, port } => {
            w.u32(C_NEW_STDIO_FWD)
                .u32(*id)
                .string(b"")
                .string(host.as_bytes())
                .u32(*port);
        }
        Request::StopListening { id } => {
            w.u32(C_STOP_LISTENING).u32(*id);
        }
        Request::Info { id, name } => {
            w.u32(C_EXT_INFO).u32(*id).string(name.as_bytes());
        }
        Request::Other { kind, id } => {
            w.u32(*kind).u32(*id);
        }
    }
    let body = w.0;
    let mut packet = u32::try_from(body.len())
        .expect("small")
        .to_be_bytes()
        .to_vec();
    packet.extend(body);
    packet
}

/// Cursor over the body of a packet.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn u32(&mut self) -> Result<u32, Malformed> {
        let (head, rest) = self.0.split_first_chunk::<4>().ok_or(Malformed)?;
        self.0 = rest;
        Ok(u32::from_be_bytes(*head))
    }

    fn flag(&mut self) -> Result<bool, Malformed> {
        Ok(self.u32()? != 0)
    }

    fn string(&mut self) -> Result<&[u8], Malformed> {
        let length = self.u32()? as usize;
        if length > self.0.len() {
            return Err(Malformed);
        }
        let (text, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(text)
    }

    fn text(&mut self) -> Result<String, Malformed> {
        String::from_utf8(self.string()?.to_vec()).map_err(|_| Malformed)
    }
}

/// Builder of the body of a packet.
struct Writer(Vec<u8>);

impl Writer {
    fn u32(&mut self, value: u32) -> &mut Self {
        self.0.extend(value.to_be_bytes());
        self
    }

    fn string(&mut self, bytes: &[u8]) -> &mut Self {
        self.u32(u32::try_from(bytes.len()).expect("small"));
        self.0.extend(bytes);
        self
    }
}
