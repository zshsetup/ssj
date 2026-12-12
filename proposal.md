# Proposal: UDP on the flaky leg of a ProxyJump, ssh as a drop-in, and forwarding

Status: the relay (part 1) is implemented in 0.2.1 and described in the README and the specification.
The raw sessions and the command line of `ssh` (part 2) are implemented in 0.4.0, with the changes
at the start of section 6. Forwarding (part 3) is not implemented. Parts 1 and 2 were
written against 0.2.0 (protocol 2), part 3 against 0.3.1 (protocol 3). Protocol 3 went to the size
of the terminal in pixels (0.3.0), so the raw sessions now take protocol 4.

Three ideas; the third builds on the second:

1. **Relay through the first jump host** (release 0.2.1, protocol 2): the session
   speaks UDP (QUIC) across the flaky network to the first jump host, and ssh's stdio
   from there to the backend.
1. **`ssj ssh`, a drop-in for `ssh`** (release 0.4.0, protocol 4 that is not tied to
   a pty): raw (pty-less) sessions so that tools such as Zed, rsync and git get
   resumable connections.
1. **Forwarding** (`-L`, `-R`, `-D`, `-W`, and UDP, which `ssh` cannot forward at all):
   forwarded connections that freeze through an outage instead of dying, over QUIC
   when UDP gets through and over the ssh channel when it does not.

## 1. Use case and problem

Typical setup:

```
laptop ---- flaky internet ----> VPS (jump) ---- clean link ----> backend
```

The backends only offer ssh. Today, when `ssh -G` reports a `ProxyJump`, ssj uses
the ssh stdio tier for the whole path, so the flaky leg is plain TCP inside ssh.
A short outage or a change of address then stalls the connection or kills it, which
is what the UDP tier avoids on a direct connection (roaming, QUIC loss recovery,
sub-second resume). We want UDP on the flaky leg only; the clean leg may stay on
ssh stdio.

### Goals

- A session to a backend behind one or more jumps survives outages and roaming on
  the first leg the same way a direct UDP session does.
- The jump host is not trusted with plaintext and holds no secrets that matter
  after the session ends.
- No change for direct hosts. If anything in the relay path fails, fall back to
  today's behaviour (ssh stdio through the jump).
- Only the first jump gets UDP. Further jumps stay inside the ssh stdio leg
  (`ssh -J rest backend`).

### Non-goals

- UDP on the clean leg, or TCP/socket transports (removed in 0.2.0).
- Relaying through hosts that have no `ssj-server`. They keep the current path.

## 2. Options considered

**A. Terminate at the jump (session on the jump).** The jump runs `ssh backend`
inside a pty session. Simple, but the backend credentials must be on the jump, the
jump sees everything, and the session lives on the wrong machine. Rejected.

**B. Stream relay.** QUIC from the client ends at the jump, which bridges the
session stream to `ssh backend ssj-server --stdio`. Reuses existing frames, but the
jump sees plaintext and has to be trusted like a shell on the backend. Possible as
an opt-in fallback, not the default.

**C. Opaque datagram relay (recommended).** The QUIC connection stays end to end
between client and backend, with the existing pinned mutual TLS. The jump only
forwards packets: UDP towards the client, length-framed datagrams inside an ssh
stdio stream towards the backend.

```
client quinn <-UDP+envelope-> jump relay <-datagrams in ssh stdio-> backend quinn
        \________________ one QUIC connection, end-to-end TLS ________________/
```

The jump never holds keys for the session, cannot read or modify it, and can only
drop it. The clean leg is a reliable stream, so nested loss recovery does not
matter there.

**D. Reverse leg.** The backend dials out to the jump. Removes the question of how
the jump authenticates to the backend, but needs outbound connectivity from the
backend and a listening port on the jump. Keep as a variant if the credential
question below has no good answer.

## 3. Design of C

### Bootstrap

1. Client runs `ssh -G backend`; a `proxyjump` with at least one hop selects the
   relay path (a `ProxyCommand` stays on the old path, since it can't be interpreted).
1. Two ssh invocations, started in parallel:
   - **To the backend through the jump** (as today, end-to-end authenticated):
     `ssj-server connect` prints the usual line with the backend's certificate
     fingerprint and token. This is the only source of trust for the pin.
   - **To the first jump:** `ssj-server relay --to backend` starts a per-session
     relay, opens a UDP port, and prints `SSJ RELAY <port> <relay-secret>`.
     The relay starts the leg with `ssh [-J rest] backend ssj-server stdio-datagrams`.
1. The client dials QUIC at `jump:port`. The relay forwards packets; the backend's
   certificate pin (from step 2, first ssh) authenticates the real peer.
1. If any step fails, or QUIC does not come up within the existing probe time, use
   the ssh stdio tier through the jump, as now. The held first ssh already makes
   this fallback free.

### Relay envelope

Every datagram between client and relay carries a small envelope:
`[session id 8][MAC 16][payload]`, keyed from a secret derived during bootstrap.

- The relay can tell sessions on one port apart and accept a client that roams to a
  new address, because it can verify the MAC without understanding QUIC.
- Spoofed packets are dropped, which also stops the relay from being used to
  redirect or amplify traffic.
- The overhead (24 bytes) is taken from the QUIC max datagram size, so the MTU
  stays the same as without the envelope.

### Which hop gets the relay

We do not assume the first jump is the only host reachable over UDP, but the first
hop is enough for the main case: the flaky part is the leg that crosses the
client's access network, which is always client to first hop. Later hops are
normally server to server on clean links, where UDP adds little and each extra
relay adds latency and a failure point.

A chain also does not prove that UDP is blocked: jumps are used for audit, policy
or authentication too. If the backend's UDP port is reachable, direct UDP to the
farthest reachable host beats a relay.

- **Version 1:** relay on the first hop only; everything beyond it stays an ssh leg
  (`ssh -J rest backend`).
- **Setting** `relay = "auto" | "first" | "none"` in `client.toml` (and a flag),
  settable per host like the other settings:
  - `none`: today's ssh stdio through the jump, with no extra connection.
  - `first`: use the relay on the first jump; the missing-server rules below apply.
  - `auto`: use the relay on the first jump when it has `ssj-server`, otherwise
    behave as `none`, without asking or installing.
- **Default:** `none` until the relay has proven itself in the benchmarks, then
  `auto`. The relay needs a second connection to the jump (a second authentication
  unless `ControlMaster` is set), which should not surprise anyone.
- **Later, only if a real chain needs it:** `last` (the farthest hop that answers)
  and an `auto` that starts the control ssh to every candidate hop in parallel and
  races the QUIC handshakes. That costs an ssh and a server process per hop, so it
  only makes sense for chains of two or three.
- ssh through the whole chain is used only for authentication, the certificate pin
  and the stdio fallback. The pin always comes from that end-to-end ssh, so it does
  not depend on which hop hosts the relay.

### Server missing on the jump

The existing `auto_install = "ask" | "always" | "never"` is reused, with the jump as
the destination (`ssj install JUMP`):

| `relay` | Jump has no `ssj-server` |
|---|---|
| `first` | The `auto_install` policy: ask on a terminal, install, or just print the hint. If it is declined or fails, print one line (`ssj: no ssj-server on JUMP, using ssh through it`) and continue over ssh stdio. The session does not abort, since it works without the relay. |
| `auto` | Never ask and never install, whatever `auto_install` says: a jump is a host we only pass through. Skip silently; `-v` says why. Optionally a one-time hint per host, kept in a small state file (not in version 1). |
| `none` | Nothing happens. |

The check runs in the ssh to the jump that starts in parallel with the one to the
backend, so a missing server costs no extra waiting.

### Library work

- Client and backend need a custom `AsyncUdpSocket` for quinn (envelope on the
  client, length-framed datagrams over stdio on the backend). **To verify:** exact
  trait shape in the quinn version we use, and what is lost without GSO/GRO.
- `ssj-server relay` is a new, small mode: a UDP socket, an ssh child, and a loop
  copying between them, with its own idle timeout and session cap.
- `ssj-net` gets the wrapped sockets. `ssj-proto` is unaffected except for the
  new `SSJ RELAY` bootstrap line.

### Authentication of the clean leg (open question)

The relay's `ssh backend` needs credentials from the jump:

1. The jump's own `~/.ssh/config` and keys, if it has them (try this first).
1. Agent forwarding from the client: pass `-A` to the jump ssh when
   `forwardagent yes` is in `ssh -G`. The leg only needs the agent while it
   authenticates, which happens inside the 20 s hold window.
1. Variant D (reverse leg) if neither is acceptable.

If the leg breaks later and can't be rebuilt, the client's reconnect falls back to a
full bootstrap. The session itself lives on the backend and is not lost.

### Security notes

- The jump sees only ciphertext, packet sizes and timing.
- A malicious jump can drop or delay the connection. It cannot MITM, because the
  pin comes through the end-to-end ssh to the backend and never through the jump.
- The relay secret only authorizes forwarding to that session's backend.

## 4. Testing and measurement

- Docker topology client / flaky / jump / clean / backend, based on the existing
  train-link harness (`bench/`): outage recovery, keystroke latency under loss,
  roaming (address change mid-session), bulk throughput.
- Compare three configurations: ssh `-J` (reference), ssj stdio through the jump
  (today), ssj relay (this proposal). Success means the relay matches a direct
  UDP session on the first leg.
- Failure cases: no `ssj-server` on the jump, UDP blocked, leg authentication
  failing, jump restart mid-session, relay idle timeout.
- Fuzz the envelope parser.

## 5. Shared groundwork: protocol 4 (no terminal)

The raw sessions and the TCP forwards (section 7) need the session layer to stop assuming a
terminal.

- Channel ids on the output stream (stdout / stderr), EOF half-close and an
  exit-status frame.
- A per-session `pty` property. With `pty = true` everything stays as it is today
  (redraw on resume, escape tracking, local echo, status text, `slow_client = drop`).
  With `pty = false` there is none of that: bounded backpressure instead of
  dropping, and a resume that fails if the replay buffer can't cover the gap.
- This is a new protocol version, 4 (protocol 3 went to the size in pixels in 0.3.0), and makes
  0.4.0. The existing outage and latency benchmarks must show no change on the pty path.

## 6. `ssj ssh`: drop-in for ssh

As implemented in 0.4.0, the shape differs from the plan below:

- `ssj` itself takes the command line of `ssh` (`ssj host cmd`), so there is no `ssj ssh` and no
  `ssj connect`. The commands for the sessions moved to `ssjs` (or `ssj-sessions`), the same
  program under another name, which the release archive has as links.
- For an option of `ssh` that `ssj` does not take yet, `ssj` runs the real `ssh` with the line
  (`cli::PASSED_ON`): the queries `-Q` and `-G`, `-s`, and
  `-w -X -Y -O -Z`. So does a setting of the ssh config that `ssj` does
  not take yet (a `RemoteForward` without a target, `ForwardX11`, `ControlMaster yes`,
  `SessionType subsystem`,
  `ForkAfterAuthentication`, and `Tunnel`). `RemoteCommand`, `SessionType none`, and
  `RequestTTY` are in `ssj`: the start line carries what the session runs. Nothing is
  refused: an option moves from the real `ssh` to `ssj` when `ssj` does it, with its tests and
  the regress tests of OpenSSH that use it. A host without the server is installed as before
  (`auto_install`).
- `ssjs dropin enable|disable` makes and removes the link, without `SSJ_REAL_SSH`: the real
  `ssh` is the next one in the `PATH`.

### Shape

- `ssj ssh [ssh options] host [command...]` is the explicit entry point.
- The same binary named `ssh` (argv[0]) behaves identically.
- `ssj dropin enable|disable` creates or removes `~/.local/bin/ssh -> ssj`.
- The real ssh is found by skipping ourselves in `PATH` (override: `SSJ_REAL_SSH`).
  The bootstrap always calls it by absolute path, and an env var guards loops.
- We do **not** embed an SSH implementation. Authentication, host keys, `-J`, `-F`,
  `ControlPath` and agents stay the real ssh's job.

### Dispatch

| Invocation | Handled by |
|---|---|
| no command, stdin is a tty, or `-t` | existing pty session |
| command, no tty | raw session (`pty = false`) |
| `-L -R -D -W -N -f -s` | ssj (section 7; `-f` restarts `ssj` for the background) |
| `-M -O -V -G -Q`, anything unparsed | `exec` real ssh unchanged |
| remote has no `ssj-server` | real ssh (see below) |
| a `ProxyCommand` on the way (`SSJ_PROXY_COMMAND`, see the spec) | session on the one ssh of the login, no reconnect |

The bootstrap command is `command -v ssj-server && exec ssj-server ... || exec "$SHELL" -c '<cmd>'`,
with a random nonce on the hello line so the client can tell the two outcomes
apart. If there is no nonce, that first ssh is simply the plain connection and
nothing is lost. Installing the server stays explicit (`ssj install HOST`).

### Semantics to define

- **Hang instead of fail.** A normal ssh dies with the network; a resumable session
  waits. Non-interactive use needs a give-up time (from `ServerAliveInterval` x
  `ServerAliveCountMax` or `ConnectTimeout` when set, otherwise about 60 s), after
  which the exit status is 255 as ssh would give.
- **Exit status** passes through; signals map to 128+n.
- **stdin** belongs to the user's command; the bootstrap ssh must not read it.
- **Orphans:** a command whose client has gone away is reaped after a timeout.
- **Zed:** its own heartbeat (5 s x 5 misses) declares the connection dead after
  about 25 s, so ssj only hides outages shorter than that unless Zed's settings
  change. Check which ssh invocations Zed actually makes (ControlMaster, `-N`,
  `-O`) before promising anything.

### Subsystems: `-s`

Done with option B, and `Program::Subsystem` in the start line (see Subsystems in the spec).
Before, `-s` went to the real `ssh` (`cli::PASSED_ON`), so `sftp`, `scp` (which speaks SFTP
since OpenSSH 9.0), and sshfs worked through `ssj` as `ssh`, but a transfer did not survive a
lost connection. A subsystem in a session would give these transfers the resume that `ssj`
exists for. sshd chooses what a subsystem runs (`Subsystem NAME COMMAND` in `sshd_config`),
and `ssj-server` has to find the same.

**Option A: a second `ssh -s localhost NAME` on the host.** `ssj-server` logs in to its own
host and carries the bytes of that `ssh`. sshd decides everything, `internal-sftp` included. The
costs rule it out as the default:

- The second login needs a key that the host takes from itself: the forwarded agent works with
  `-A`, a password or an `-i` key file does not.
- The login comes from `127.0.0.1`, so `Match Address`, `AllowUsers user@net`, and `from=` in
  `authorized_keys` judge it otherwise than the real one, either way.
- sshd must listen on localhost at a known port, and each transfer is one more login in the logs,
  for fail2ban and `MaxSessions`.

**Option B: find on the host what sshd would run (preferred).** A user whom sshd allows only
SFTP (`ForceCommand internal-sftp`, `ChrootDirectory`) cannot start `ssj-server` at all, since
the forced command takes the place of it. Whoever runs `ssj-server` has a shell and could run
`sftp-server` by hand, so running it for them passes no restriction by. What is left is to find
the program:

1. Read `Subsystem NAME COMMAND` from `/etc/ssh/sshd_config` and the files of its `Include`,
   where they can be read (mode 644 on Debian, Ubuntu, and macOS, 600 on RHEL and Fedora). This
   keeps the arguments of the admin, such as `-l INFO -f AUTHPRIV`. `Match` blocks are not
   evaluated: `sshd -T -C user=...` would, but it needs root.
1. For `internal-sftp`, or a config that cannot be read, run `sftp-server`, which is the code of
   `internal-sftp` as a program, from the known places: `/usr/lib/openssh/sftp-server` (Debian,
   Ubuntu), `/usr/libexec/openssh/sftp-server` (RHEL, Fedora), `/usr/libexec/sftp-server`
   (macOS), and `/usr/lib/ssh/sftp-server` (Arch).
1. Run it as sshd does, with the shell of the user and `-c`, in a session without a terminal
   (protocol 4), so the records, `InputEnd`, and the exit code are those of a command.
1. With nothing found (an unknown subsystem, or no `sftp-server`), the server answers that it
   has no such subsystem, and the client falls back to the real `ssh -s`, as now.

**Shape.** A field in `Hello::Start` (or a `--subsystem NAME` for the server) in place of the
command; the client sends it for `-s`, with the first word of the command as the name, as `ssh`
takes it. 0.4.0 is not out, so this needs no new version of the protocol. Tests: a fake
`sftp-server` behind a config in a temporary directory, the fallback, and `sftp` and `scp`
through `ssj` in the regress run (`sftp-uri`, `match-subsystem`; `forcecommand` stays a forced
command).

**Open.** Whether an SFTP transfer that resumes is worth more than one that sshd starts exactly:
a `Subsystem` behind a `Match` that only `sshd -T` would see gives another program than sshd.

### Shared connections: `-M` and `-O`

An `ssj` master listens on the `ControlPath` itself and speaks the protocol of the control socket
of `ssh` (`PROTOCOL.mux`), so that any `ssh`, the real one or `ssj`, asks it unchanged:
`-O check`, `exit`, `stop`, `forward`, and `cancel`, and `ssh -S PATH host cmd` for a session
through it. `ssj` passes `-O` on to the real `ssh`, which speaks the protocol. Its connection is
QUIC, which survives a change of network, where the TCP connection of an `ssh` master dies
without the master noticing.

1. The control: the socket, `check`, `exit`, `stop`, and `forward` and `cancel` of `-L`, `-D`,
   and `-R` on the live session (`ClientFrame::Unlisten` for `-O cancel -R`). Done (`master`,
   `mux`), tested with the real `ssh -O`.
1. Sessions through the master (`MUX_C_NEW_SESSION`, `MUX_C_NEW_STDIO_FWD`): the descriptors of
   the client over the socket (`SCM_RIGHTS`), and a frame that asks the server for a sibling
   session over the live connection, without a login (`ClientFrame::Spawn`). Done.
1. `-O conninfo` and `-O chaninfo` (the `info` extension): done, with what the master has. The
   regress test `multiplex` reads the key exchange, the cipher, and the compression of SSH from
   it, which a master of `ssj` does not have, so it fails with an `ssj` master in any case.
1. `-M` and `ControlMaster yes` go to `ssj`. Done; `multiplex`, `forward-control`, and
   `connection-timeout` are known failures (see the spec).
1. `-O proxy` (the client speaks the connection protocol of SSH to the master: channels, `exec`,
   `pty-req`, `env`, and the exit status), if a tool needs it.
1. `ControlPersist`, with `-f`.

## 7. Forwarding: `-L`, `-R`, `-D`, `-W`, and UDP

### Use case

`ssh -L 8080:db:5432 host` dies with the network, and every connection through it
with it. Only the ssj link is flaky: the TCP connections on either side of it (the
app to the ssj client, `ssj-server` to the target) stay on one machine or a clean
network and never notice an outage. So a `psql` through an ssj forward would freeze
in a train tunnel and go on afterwards, which neither ssh nor mosh (no forwarding)
can do. `ssh` forwards no UDP at all (`-w` is a tun-device VPN that needs root and
`PermitTunnel`), so UDP forwards would be new rather than a faster copy.

### Shape

- `-L`, `-R`, `-D` and `-W` keep exactly the meaning and syntax of `ssh`, in
  `ssj ssh` and in `ssj connect`.
- The forwards of the configuration count too: `ssh -G` prints them as
  `localforward`, `remoteforward` and `dynamicforward`, together with those of `-L`,
  `-R`, `-D` and `-o`. `clearallforwardings yes` empties the list, `gatewayports` and
  `exitonforwardfailure` apply as in `ssh`.
- UDP gets options that only ssj knows, never a free short letter such as `-U`: the
  drop-in hands unknown letters to the real ssh, and a later OpenSSH could take one.
  Names to settle: `--udp-forward [bind:]port:host:port` (local) and
  `--udp-remote-forward` (remote), and `udp_forward = [...]` in `client.toml`.
- A forward belongs to the client process, as in `ssh`: set up on connect or
  attach, frozen while the connection is lost, closed at the give-up time, on exit,
  and on detach. `ssj attach` with the same options sets it up again. A port that is
  taken (a second client attached) is a warning, or the end with
  `ExitOnForwardFailure`.

### Reading `ssh -G`

No crate: `ssh -G` has already resolved `Include`, `Match`, tokens and the command
line, and every line is a lowercase key and a value. `parse_ssh_config` in
`tunnel.rs` gets three more keys:

```rust
pub enum Endpoint {
    Tcp { host: Option<String>, port: u16 }, // None: the default bind address
    Unix(PathBuf),
}

pub enum Forward {
    Local { listen: Endpoint, target: Endpoint },          // localforward
    Remote { listen: Endpoint, target: Option<Endpoint> }, // remoteforward; None: SOCKS
    Dynamic { listen: Endpoint },                          // dynamicforward
}
```

What OpenSSH 10.5 prints, and the quirks:

```
localforward 8080 [db]:5432
localforward [127.0.0.1]:9000 /tmp/s
localforward 7000 [::1]:70
remoteforward 2222 [localhost]:22
remoteforward 1080 [socks]:0         -R with a port only: SOCKS on the remote side
dynamicforward 1081
dynamicforward [127.0.0.1]:9000      not a -D: the -L to a socket again
```

- Hosts come in brackets, the default bind address is left out, a socket is a bare
  path.
- A `-L` to a Unix socket shows up a second time as `dynamicforward` (OpenSSH takes
  a forward without a target host for a dynamic one). It is dropped when its listen
  address is also a `localforward` to a socket.
- The parser is fuzzed like the relay envelope, and tested against the real output.

To verify first (no protocol change, a patch release): ssj passes no
`ClearAllForwardings`, so every `ssh` it starts for a host with forwards in its
configuration (the bootstrap, the parallel relay bootstrap, the held channel)
probably sets them up too: `bind: Address already in use` from all but one, and a
forward that ends without a word when the held channel hands over to QUIC. If so,
`-o ClearAllForwardings=yes` on the internal calls, until ssj carries the forwards
itself.

### TCP forwards

A forwarded connection is a byte stream with the needs of a raw session (section 5):
byte-exact, EOF half-close, backpressure, and a resume that replays exactly what is
missing or fails. Beyond a raw session it needs:

- **Many streams per session.** Frames to open (with the target), carry data, send
  EOF, and close a stream with a reason, each with a stream id. The multiplexing is
  in ssj's frames, since the ssh stdio transport carries everything in one byte
  stream; one QUIC stream per forwarded connection (no head-of-line blocking between
  them) is a later step for the QUIC transport.
- **Replay buffers in both directions per stream.** Today the client keeps only typed
  input; a forward sends bulk data both ways. Each stream gets a bounded buffer with
  backpressure on each side, and the session a cap on all of them together.
- **On the server, a backend that connects** to `host:port` (or a socket) instead of
  spawning a process with pipes (`Backend` in `ssj-server`).
- **`-W host:port`:** one stream to a TCP target on stdin and stdout, no
  multiplexing. As `ProxyCommand ssj -W %h:%p jump` it gives any `ssh` (and what
  runs on it) a resumable first leg. Done.
- **`-D`:** SOCKS 4 and 5 on the client, then the same as `-L` with the target from
  the request.
- **`-R`:** the server listens and, per connection it accepts, asks the client to
  open the stream to the local target: the first streams that start on the server.

#### Frames

Implemented in `ssj_proto::stream` (see Streams in the spec), with these changes to the draft:
`Data` carries its offset, so that a resend may overlap, `Ack` says whether the end came,
`StreamEof` is `End` with the length of the stream, and the listen frames come with the forwards.

The same frames go both ways, in `ClientFrame` and `ServerFrame`, since `-L` and `-D`
streams start on the client and `-R` streams on the server:

| Frame | Meaning |
|---|---|
| `Listen(index, endpoint)` | client: listen for the `-R` forward `index` (sent on every connection, as `InputEnd`) |
| `Listening(index, port)` / `ListenFailed(index, reason)` | server: the answer, with the port that `-R 0` got |
| `StreamOpen(id, target)` | open stream `id` to a target (`-L`, `-D`) or for forward `index` (`-R`) |
| `StreamOpened(id)` / `StreamRefused(id, reason)` | the connect worked, or why not |
| `StreamData(id, bytes)` | the next bytes of the stream; the offset is counted, not sent |
| `StreamAck(id, received)` | bytes of the stream received in all; frees the replay buffer |
| `StreamEof(id)` | the writer is done (half-close) |
| `StreamClose(id)` | both sides are done, or the stream failed |

- The client numbers its streams even, the server odd, so neither waits for the other.
- A stream outlives the connection: each side keeps what the other has not acked, at
  most a window per stream (the flow control, 256 KiB to start) and a cap for the
  session. A full window stops reading from the local socket, so the app sees
  backpressure, not loss.
- After a reconnect each side sends a `StreamAck` for every open stream, and the other
  sends again from there. A stream whose bytes are gone (it cannot happen within the
  window) is closed, so it fails, never corrupts.
- The forwards end with the client (exit, detach, give-up time); `-R` listeners close
  with the last connection of the client, as `ssh` closes them with the session.
- `-N` is a session without a process: the server starts no shell, and the session
  carries the forwards until the client ends it. Done, with an idle program in place of
  the shell (see Forwards in the spec).

### UDP forwards

```
app --UDP--> ssj client == QUIC datagrams, or frames in the ssh stream ==> ssj-server --UDP--> target
```

Only the middle leg is not UDP, and only when it must not be: QUIC datagrams
(RFC 9221, off today: `datagram_receive_buffer_size(None)` in `ssj-net`) when UDP gets
through, length-framed datagrams in the session stream only when it does not. The
relay already frames datagrams in a byte stream (`push_frame`, `write_frame` in
`ssj-net/src/relay.rs`, `u16` length), which fits UDP's 65,507 bytes once an
association id is added.

The rule is to lose datagrams and never queue them. Carried naively, TCP makes UDP
reliable and late: one lost segment holds up every datagram behind it, a voice or
DNS datagram two seconds late is worse than none, and a protocol with its own
congestion control inside (QUIC, WireGuard) sees delay instead of loss and fights
the outer one, as TCP over TCP does.

- A small queue per direction, bounded by age (100 to 200 ms) and not by bytes. A
  datagram that would exceed it, or is too old when its turn comes, is dropped.
- The UDP socket is never blocked; a backed-up stream drops.
- Datagrams are not part of the acknowledged stream: nothing is replayed after a
  reconnect, the forward just goes on. This is the opposite of the TCP forwards.
- Associations: each source address on the listening side gets an id and, on the
  other side, a UDP socket of its own (connected to the target, so replies find
  their way back and nothing else is accepted). Idle ones end after 60 to 180 s,
  like a NAT entry. The ids survive the hand-over from the ssh channel to QUIC,
  which is a moment of loss and no more.
- A datagram larger than a QUIC datagram (about 1,200 to 1,400 bytes) is dropped, as
  a path with a smaller MTU would do; DNS, WireGuard and QUIC stay below it.
- The forward code sees one interface, "send this datagram, best effort", and the
  transport below picks the QUIC datagram or the stream frame.

The UDP forwards need no raw sessions, so they can come before the TCP ones.

### Outages and the timeouts of the apps

- The local sockets are frozen during an outage, never closed, until the give-up
  time. At the TCP level nothing dies: the kernel answers keepalives and the
  zero-window probes of a connection that ssj does not read.
- While there is no connection, ssj reads what the app writes into a larger buffer,
  so typical outages do not even block a write.
- What does kill connections is an app waiting for its peer: heartbeats that need an
  answer (Zed, WebSocket, gRPC, MQTT) and read timeouts (`rsync --timeout`, database
  and HTTP clients). Reading their bytes slowly does not satisfy them, and ssj cannot
  make up bytes in a stream: TLS or ssh inside rejects them, plaintext loses sync,
  and the real bytes would follow out of place. Only a responder that knows the
  protocol could answer, which is fragile and defeats the check the app makes on
  purpose. So ssj hides outages shorter than the shortest such timeout, and no
  longer.

### Security

- Listeners bind to loopback unless `GatewayPorts` (or `-g`) says otherwise, on both
  sides. `-D` has no authentication of its own, which is why it stays on loopback.
- `ssj-server` runs as the user, who could forward with `socat` from a shell anyway.
  But `sshd`'s `AllowTcpForwarding no` (and `PermitOpen`, `PermitListen`) is a policy
  of the admin that ssj would go around, and `sshd -T` needs root to read it. A
  setting in `server.toml` (`forwarding = true | false`, targets allowed) is the
  minimum.
- A UDP association answers only its target (connected socket), so the server is no
  open relay and amplifies nothing.
- Caps on streams, associations, and buffer memory per session, so one client
  cannot exhaust the server.
- Unix sockets that ssj creates get the permissions `ssh` gives them (`StreamLocalBindMask`).

### Testing

- The forward parser: fuzzed, and checked against `ssh -G` of a set of `-L`, `-R`,
  `-D` and `-o` forms (the output above).
- A TCP forward: a 1 GB byte-exact copy through outages in both directions, with
  half-close.
- A UDP forward on the train link, over QUIC and over the ssh channel: the loss and
  the delay of the datagrams (the delay must stay near the age bound, not grow with
  the outage), and DNS through it.
- The bench in `bench/` with `ssh -L` as the reference.

## 8. Phases

**Release 0.2.1 (protocol stays 2): the relay.** It is a transport change plus a new
bootstrap line, so it needs no new protocol version.

1. Quinn custom sockets and the envelope in `ssj-net`, with the parser fuzzed.
1. `ssj-server relay` (UDP socket, ssh leg, idle timeout, session cap) and the
   `SSJ RELAY` line.
1. Client: read `proxyjump` from `ssh -G`, the `relay` setting and flag, the two
   parallel bootstraps, the missing-server rules, fallback to ssh stdio.
1. Docker topology and benchmarks; README, SPEC and "Considered and not planned".

0.2.1 ships when the relay beats ssj stdio through the jump on the flaky link and
matches a direct UDP session on the first leg. The default stays `none` until then.

**Release 0.4.0 (protocol 4): raw sessions and `ssj ssh`.** (Planned as 0.3.0 with
protocol 3, which went to the size in pixels.)

1. Protocol 3 and a pty-less backend (`Pipes` implementing `Backend`), raw client
   front end, exit codes, tests (1 GB byte-exact `cat` through outages).
1. `ssj ssh` argument grammar, dispatch table, fallback, `ssj dropin`.
1. Benchmarks and docs.

The two releases are independent.

**Forwarding (section 7).** Every step that adds frames is a new protocol version.

1. Patch release, no protocol change: check the forwards of the configuration in
   ssj's own `ssh` calls and add `ClearAllForwardings=yes` if they show up; parse the
   forwards of `ssh -G`. Done: every `ssh` of `ssj` gets `ClearAllForwardings=yes`,
   and a line with a forward that `ssj` does not make yet runs the real `ssh`.
1. UDP forwards: QUIC datagrams, the stream frames with the age-bounded queue,
   associations, `--udp-forward`. Needs no raw sessions.
1. `-W`: one byte-exact stream to a TCP target, on top of the raw sessions. Done, as a
   session of `-N` with one stream of the forwards (see Forwards in the spec).
1. `-L` and `-D`: streams per session, replay buffers in both directions, the
   connecting backend, SOCKS. Done (see Forwards in the spec).
1. `-R`: streams that start on the server, `--udp-remote-forward`. Done for TCP and sockets,
   without SOCKS on the server (see Forwards in the spec).
1. Benchmarks against `ssh -L`; README, SPEC, and "Out of scope for v1" updated.

## 9. Open questions

- How should the jump authenticate to the backend: its own keys, agent forwarding, or
  a reverse leg?
- Silent fallback to plain ssh when the remote has no `ssj-server`, or warn once?
- Give-up default of about 60 s for non-interactive sessions?
- Does the jump host run `ssj-server` already (it must, for the relay)?
- Is `none` the right default for 0.2.1, and `auto` after the benchmarks?
- Do forwards end on detach, or may `-R` listeners stay with the session on the
  server?
- Is `forwarding = true` in `server.toml` the right default, or should it follow a
  readable `AllowTcpForwarding` of `sshd`?
- The names of the UDP options, and whether one QUIC stream per TCP forward is worth
  it on the QUIC transport.
- Age bound of the UDP queue: one value, or one per forward?
