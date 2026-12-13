# ssj

Session survives jumps: a remote shell for flaky networks.

- The session survives roaming, IP changes, sleep, and packet loss.
- The scrollback of the local terminal keeps working.
- The server runs without root and without a daemon.
- Transport: QUIC over UDP, with the `ssh` channel as fallback.

`ssh` logs in and starts the server, which then speaks to the client directly. A lost connection
leaves the session running, and the client reconnects on its own.

## Prerequisites

- `ssh` access to the host. No root, no daemon, and no open port are needed.
- macOS (arm64) or Linux (x86_64 or arm64) on both sides.
- To build from source: Rust (edition 2024).

## Installation

### The client

Download the archive for your system from the
[releases](https://github.com/zshsetup/ssj/releases) page, check it against `SHA256SUMS`, and
unpack it:

```shell
curl -LO https://github.com/zshsetup/ssj/releases/latest/download/ssj-VERSION-TARGET.tar.gz
tar xzf ssj-VERSION-TARGET.tar.gz
```

| `TARGET` | System |
| ---------------------------- | --------------------------------- |
| `aarch64-apple-darwin` | macOS on Apple silicon |
| `x86_64-unknown-linux-musl` | Linux x86_64, static (any distro) |
| `aarch64-unknown-linux-musl` | Linux arm64, static (any distro) |
| `x86_64-unknown-linux-gnu` | Linux x86_64, glibc |
| `aarch64-unknown-linux-gnu` | Linux arm64, glibc |

```text
ssj-VERSION-TARGET/
├── ssj                        # put it on your PATH, e.g. ~/.local/bin/
├── ssjs -> ssj                # the session commands, next to ssj
├── ssj-sessions -> ssj        # the same, under a longer name
├── ssj.1, ssjs.1              # man pages, e.g. ~/.local/share/man/man1/
└── completions/               # Bash (`source` them), Zsh (fpath), and Fish
```

To build from source:

```shell
cargo install --path crates/ssj-client
cargo install --path crates/ssj-server
ln -s ssj ~/.cargo/bin/ssjs
cargo run -p ssj-assets -- DIR   # man pages and completions
```

### The server on the host

```shell
ssjs install user@host
```

- The server goes to `~/.local/share/ssj/bin/ssj-server-p<N>`, where `N` is the protocol version.
- It is downloaded from the release of your client and checked against `SHA256SUMS`.
  `--server-binary FILE` uploads a file instead, and `--download-url` names another source.
- The upload is checked on the host and tested before it replaces anything.
- Linux with glibc 2.17 or newer gets the `gnu` build, any other Linux the `musl` build.
- Running it again upgrades the host. Running sessions keep their old process.
- Behind a jump host, the command installs the server there too, for the relay.

When the server is missing, `ssj user@host` offers to install it. `SSJ_AUTO_INSTALL` sets what
happens: `ask` (default, `[Y/n]` on a terminal, no install without one), `always`, or `never`.
`--install` and `--no-install` override it.

## Usage

The program has two command lines, chosen by the name it runs under:

- `ssj` (or `ssh`) takes the command line of `ssh`.
- `ssjs` (or `ssj-sessions`) has the commands for the sessions of a host.

| Command | What it does |
| ---------------------------------- | --------------------------------------------------------------- |
| `ssj user@host` | Starts a session with a shell. |
| `ssj --name work user@host` | Joins the session `work`, or starts it. |
| `ssj user@host make -j8` | Runs a command in a session. |
| `ssjs list user@host` | Lists the sessions with state, age, and name (`--json`). |
| `ssjs attach user@host [ID]` | Joins a running session. `ID` is an id or a name. |
| `ssjs detach user@host [ID...]` | Makes the clients leave. The sessions keep running. |
| `ssjs kill [-f] user@host [ID...]` | Ends sessions. |
| `ssjs install user@host` | Puts the server on the host. |
| `ssjs edit user@host` | Edits `server.toml` on the host. |
| `ssjs dropin enable\|disable` | Makes `~/.local/bin/ssh` a link to `ssj`, or removes it. |

Without an `ID`, a command takes the only session. With several sessions, a terminal gets a menu
(arrow keys or `j` and `k`, Enter, and `q`), and a script gets an error.

Run `ssj --help`, `ssjs --help`, `man ssj`, or `man ssjs` for all options.

### Options of `ssh`

`ssj` takes these options of `ssh`:

- `-4 -6 -B -b -c -C -E -F -I -i -J -K -k -l -m -o -P -p -S -x -y`, `-e none`, and `-2`.
- `-t`, `-tt`, `-T`, `-n`, `-f`, `-v`, `-q`, `-A`, and `-a`.
- `-L`, `-R`, `-D`, `-g`, `-N`, and `-W` for forwards.
- `-s` for subsystems, and `-M` for shared connections.

For `-Q`, `-G`, `-w`, `-X`, `-Y`, `-O`, and `-Z`, `ssj` runs the real `ssh`, and so it does for
`RemoteForward` without a target, `ForwardX11 yes`, and `Tunnel` in the ssh config. Such a
connection does not survive a lost network.

### In place of `ssh`

```shell
ssjs dropin enable    # ~/.local/bin/ssh -> ssj; --dir DIR for another directory
ssjs dropin disable
```

The link makes every `ssh` a session that survives jumps, also the ones that `git` and `rsync`
run. The directory must come before the real `ssh` in `PATH`. `ssj` runs the real `ssh` for its
login, and for any option it does not take. The OpenSSH regress tests run with `ssj` as `ssh` (see
`tests/openssh/`).

## Sessions

`ssj` prints `[started session work (ID) on user@host]` when a session starts, and
`[detached from session; it keeps running: ssjs attach user@host]` when you leave. `-q` turns
these lines off.

| Action | Effect |
| --------------------------------------------- | -------------------------------------------------- |
| `exit`, Ctrl-D | Ends the session with the exit code of the shell. |
| `ssjs kill user@host [ID]` | Ends the session from another terminal. |
| Closing the terminal, `SIGHUP`, `SIGTERM` | Ends the session, as with `ssh`. |
| The detach key (`ctrl-\`) | Leaves the session running. |
| `ssjs detach user@host [ID]` | The same, from another terminal. |
| A lost connection, `kill -9` of `ssj` | Leaves the session running. |

- The detach key works anywhere, also inside a full-screen program, which does not receive it.
  `--detach-key ctrl-]` or `SSJ_DETACH_KEY` sets another key, and `none` turns it off.
- Inside an `ssh` session, closing the terminal detaches instead, since the connection is more
  likely lost than closed on purpose.
- `ssjs attach` redraws the screen: the shell shows its prompt again.
- A detached session runs until you end it. `detached_timeout` in `server.toml` ends a session
  after a lost connection, and `max_detached` also after a detach.

### Running a command

`ssj user@host COMMAND` runs `$SHELL -c COMMAND` on the host and ends with its exit code, as `ssh`
does. `RemoteCommand` and `SessionType none` of the ssh config work too.

A terminal on the host follows the rules of `ssh`:

| Command line | Terminal on the host |
| ----------------------- | ------------------------------------------------------- |
| `ssj host` | Yes, when stdin is a terminal. |
| `ssj host COMMAND` | No. |
| `ssj -t host COMMAND` | Yes, when stdin is a terminal. |
| `ssj -tt host COMMAND` | Yes. |
| `ssj -T host` | No. |

Without a terminal, every byte passes unchanged, stdout and stderr stay apart, and the end of the
input reaches the command, so `git`, `rsync`, and `ssj host tar c dir | tar x` work. Such a session
survives a lost connection, but only the client that started it can resume it.

## Connection

- The window title shows `no response from the server` or `connection lost, reconnecting`.
  The session keeps running, and what you type is sent when the connection is back.
- `ssj` notices a network change or a wake from sleep, and moves to the new path at once.
- On the `ssh` channel, a connection that does not answer for 3 seconds gets spares: up to six
  new connections, of which the first that works takes over.

### Transports

`ssj` tries QUIC over UDP first (`udp`), then the `ssh` channel (`stdio`). `--transport` or
`SSJ_TRANSPORT` picks one.

- A new `ssh` cannot ask for a passphrase, so use an agent, or `ControlMaster auto` with
  `ControlPersist` in the ssh config.
- Behind a jump host (`ProxyJump`), the relay sends UDP to the first jump host, which passes it on
  over `ssh`. It needs `ssj-server` on the jump host. `SSJ_RELAY` or `--relay`: `auto` (default)
  uses it when the server is there, `first` offers to install it, and `none` turns it off. The
  jump host cannot read the session.

### Speed

- Congestion control starts with CUBIC and moves to BBR when packets get lost without a queue, as
  on Wi-Fi and mobile links. `SSJ_CONGESTION` or `--congestion` forces `bbr` or `cubic`.
- With `slow_client = "drop"` (default), a slow link never slows the program on the host: the
  oldest output beyond `live_backlog` is skipped with a notice. `"wait"` waits, as `ssh` does.
- While you are away, the server keeps the newest `replay_capacity` bytes of output (4 MiB).

## Features

### Port forwarding

`-L`, `-R`, `-D`, `-W`, and `-N` work as with `ssh`, and so do `LocalForward`, `RemoteForward`,
and `DynamicForward`, bind addresses, Unix sockets, and `-g`. A connection through a forward
survives a lost network without losing a byte.

- `ssj -W %h:%p jump` as a `ProxyCommand` gives any `ssh` a first hop that survives a lost network.
- `-D` answers SOCKS 4, 4a, and 5.
- The connections end with `ssj`. The listeners of `-R` stay with the session.
- `ssj-server` follows the forwarding rules of `sshd_config`, also in `Match` blocks, but not the
  options of a key in `authorized_keys`.

### Subsystems

`ssj -s host sftp` runs the subsystem in a session, so `sftp`, `scp`, and sshfs through `ssj`
survive a lost network. `ssj-server` runs the `Subsystem` of `sshd_config`. A subsystem it cannot
find, or a host that allows only SFTP, goes to the real `ssh`.

### Shared connections

`ssj -M -S PATH host` (or `ControlMaster yes`) is a master for `ssh -S PATH` and `ssj -S PATH`.
The sessions through it survive a lost network too. `-O check`, `exit`, `stop`, `forward`, `cancel`,
and `conninfo` work. `-O proxy` is refused. `ControlMaster auto` makes no `ssj` master.

### Agent forwarding

`-A` or `ForwardAgent` lets programs on the host use your ssh agent, and `-a` turns it off. Anyone
who can use the agent socket on the host can have it sign while you are connected, so use it only
on hosts you trust. Only listing keys and signing are passed on.

### Local echo

`--local-echo auto` or `SSJ_LOCAL_ECHO=auto` shows typed characters at once, dimmed, until the
server echoes them. It covers plain typing at a shell prompt, and stops at control keys, wide
characters, full-screen programs, and password prompts.

### Compression

`-C` or `Compression yes` compresses the session with zstd while the link is the limit. It is off by
default: compressing secrets together with text from others can leak them through the size of the
data.

### Debug output

`-v`, `-vv`, and `-vvv` print the steps, the details, and every frame. `-E FILE` writes them to a
file (`--log-file` for `ssjs`). Nothing typed or printed in the session is logged.

## Configuration

`ssj` follows the ssh config (`ssh -G`), such as `ForwardAgent`, `SendEnv`, `Compression`, and
`ControlPath`. `ssj-server` follows `sshd_config`, such as `AcceptEnv`, `Subsystem`, and the
forwarding rules. The rest are environment variables, which the flags override:

```sh
SSJ_AUTO_INSTALL=ask           # ask, always, or never
SSJ_DETACH_KEY='ctrl-\'        # ctrl-A to ctrl-_, or none
SSJ_SSH_COMMAND='ssh -J jump'  # replaces ssh
SSJ_TRANSPORT=auto             # auto, udp, or stdio
SSJ_RELAY=auto                 # none, auto, or first
SSJ_AUTO_ATTACH=no             # yes: ssj host joins the only session without a client
SSJ_LOCAL_ECHO=off             # off or auto
SSJ_CONGESTION=auto            # auto, bbr, or cubic (unset: the server decides)
```

`$XDG_CONFIG_HOME/ssj/server.toml` on the host:

```toml
port_range = "60000:61000"            # UDP ports, "0" for any
detached_timeout = "none"             # seconds without a client
max_detached = "none"                 # the same, also after a detach
replay_capacity = 4194304             # bytes of output kept while you are away
slow_client = "drop"                  # "drop" or "wait"
live_backlog = 1048576                # bytes that may wait for a slow client (drop)
away_after = 10                       # seconds a silent client may hold the output (wait)
congestion = "auto"                   # "auto", "bbr", or "cubic"
sshd_config = "/etc/ssh/sshd_config"  # only the file sets it
```

`ssjs edit user@host` edits it in `$EDITOR`. The server checks the text before it is saved.

| Path | Content |
| -------------------------------- | ------------------------------------------- |
| `$XDG_CONFIG_HOME/ssj/` | `server.toml` on the host |
| `$XDG_STATE_HOME/ssj/` | State of the server |
| `$XDG_CACHE_HOME/ssj/sessions/` | Session names for tab completion |
| `$XDG_RUNTIME_DIR/ssj/` | Control sockets |
| `~/.local/share/ssj/bin/` | Server files on the host |

## Security

- `ssh` does the authentication. `ssj` stores no passwords or keys.
- Each session uses fresh certificates on both sides, pinned through the `ssh` login.
- An open UDP port allows only handshakes, which are rate limited.
- A detached session is a shell running in the background. `ssjs list` finds forgotten ones.
- Escape sequences from the host reach your terminal, as with `ssh`.

## Protocol versions

A client and a server talk only if they speak the same protocol. After an upgrade that changes it,
run `ssjs install HOST` again. Servers of different protocols sit side by side.

| Protocol | First release | Change |
| -------- | ------------- | ------------------------------------------------------------- |
| 1 | 0.1.0 | First published format. |
| 2 | 0.2.0 | Frames encoded with `postcard`. |
| 3 | 0.3.0 | The window size carries pixels. |
| 4 | 0.4.0 | Sessions without a terminal, forwards, and shared connections. |

## Development

- `cargo nextest run --workspace` runs the tests (`.config/nextest.toml`). `cargo test` works too,
  but does not stop a hanging test.
- `tests/openssh/run.sh` runs the OpenSSH regress tests with `ssj` as `ssh`, in Docker.
- `bench/bench.py --host user@host` compares `ssh`, `mosh`, `et`, `tssh`, and `ssj`.
  `bench/docker-bench.sh` runs it between two containers with a simulated link
  (`NETEM="delay 40ms loss 1%"`).

## License

MIT
