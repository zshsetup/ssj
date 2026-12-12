//! The SOCKS side of a dynamic forward (`-D`): versions 4, 4a, and 5, the `CONNECT` command
//! only, and no authentication, as with `ssh`.
//!
//! As `ssh` does, the client answers with success at once and opens the stream after: a target
//! that cannot be reached closes the connection then.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use ssj_proto::stream::{MAX_HOST_LEN, Target};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const CONNECT: u8 = 1;
/// The longest user name of SOCKS 4 that is read.
const MAX_USER_LEN: usize = 255;

/// Reads the request of a SOCKS client, answers it, and returns its target. Reads nothing past
/// the request, so the bytes that the client sends after it stay in the socket.
pub async fn request<S: AsyncRead + AsyncWrite + Unpin>(socket: &mut S) -> io::Result<Target> {
    match socket.read_u8().await? {
        4 => version_4(socket).await,
        5 => version_5(socket).await,
        version => Err(refused(&format!("SOCKS version {version}"))),
    }
}

async fn version_4<S: AsyncRead + AsyncWrite + Unpin>(socket: &mut S) -> io::Result<Target> {
    let command = socket.read_u8().await?;
    let port = socket.read_u16().await?;
    let mut ip = [0u8; 4];
    socket.read_exact(&mut ip).await?;
    read_text(socket, MAX_USER_LEN).await?;
    // SOCKS 4a: an address of 0.0.0.x with x other than 0 says that a host name follows.
    let host = if ip[..3] == [0, 0, 0] && ip[3] != 0 {
        read_text(socket, MAX_HOST_LEN).await?
    } else {
        Ipv4Addr::from(ip).to_string()
    };
    if command != CONNECT {
        socket.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await?;
        return Err(refused(&format!("SOCKS 4 command {command}")));
    }
    let [high, low] = port.to_be_bytes();
    socket
        .write_all(&[0, 0x5a, high, low, ip[0], ip[1], ip[2], ip[3]])
        .await?;
    Ok(Target::Tcp { host, port })
}

async fn version_5<S: AsyncRead + AsyncWrite + Unpin>(socket: &mut S) -> io::Result<Target> {
    let count = socket.read_u8().await?;
    let mut methods = vec![0u8; usize::from(count)];
    socket.read_exact(&mut methods).await?;
    // only "no authentication": the listener is on the loopback address, as with `ssh`.
    if !methods.contains(&0) {
        socket.write_all(&[5, 0xff]).await?;
        return Err(refused("SOCKS 5 without the method of no authentication"));
    }
    socket.write_all(&[5, 0]).await?;
    let mut head = [0u8; 4];
    socket.read_exact(&mut head).await?;
    let [version, command, _, kind] = head;
    if version != 5 {
        return Err(refused(&format!("SOCKS 5 request of version {version}")));
    }
    let host = match kind {
        1 => {
            let mut ip = [0u8; 4];
            socket.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let mut name = vec![0u8; usize::from(socket.read_u8().await?)];
            socket.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| refused("a host name that is not UTF-8"))?
        }
        4 => {
            let mut ip = [0u8; 16];
            socket.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        kind => {
            socket.write_all(&reply_5(8)).await?;
            return Err(refused(&format!("SOCKS 5 address type {kind}")));
        }
    };
    let port = socket.read_u16().await?;
    if command != CONNECT {
        socket.write_all(&reply_5(7)).await?;
        return Err(refused(&format!("SOCKS 5 command {command}")));
    }
    if host.is_empty() {
        socket.write_all(&reply_5(4)).await?;
        return Err(refused("an empty host name"));
    }
    socket.write_all(&reply_5(0)).await?;
    Ok(Target::Tcp { host, port })
}

/// Returns an answer of SOCKS 5 with the code, and the address 0.0.0.0:0 as `ssh` gives it.
fn reply_5(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// Reads text that ends with a zero byte, as SOCKS 4 sends it.
async fn read_text<S: AsyncRead + Unpin>(socket: &mut S, max: usize) -> io::Result<String> {
    let mut text = Vec::new();
    loop {
        match socket.read_u8().await? {
            0 => break,
            _ if text.len() == max => return Err(refused("a name that is too long")),
            byte => text.push(byte),
        }
    }
    String::from_utf8(text).map_err(|_| refused("a name that is not UTF-8"))
}

fn refused(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{what} is not supported"),
    )
}
