# The regress tests of OpenSSH with ssj as ssh

The regress tests of OpenSSH portable run with `ssj` in place of the `ssh` of the build, as the
link of `ssjs dropin enable` puts it in place of yours. They show which uses of `ssh` work through
`ssj`, and why the others do not.

## Prerequisites

- Docker. The tests run in a container with Debian and OpenSSH built from source.
- About 2 GB for the image and the build of `ssj`, and 15 minutes for a run.

## Usage

```shell
tests/openssh/run.sh                      # every test of LTESTS
tests/openssh/run.sh connect exit-status  # some of them
```

| Variable | Default | Meaning |
| ------------------------------- | -------------------- | ------------------------------------------------ |
| `OPENSSH_TAG` | `V_10_6_P2` | the release of OpenSSH whose tests run, and whose `ssh` is the real one |
| `BUILD` | `1` | build `ssj` and `ssj-server` first; `0` reuses the build |
| `TARGET_VOLUME` | `ssj-target-openssh` | the Docker volume with the build |
| `TEST_TIMEOUT` | `600` | seconds for one test |

The results go to `target/openssh-regress`: `results.tsv`, `summary.md`, and for each test its
log, the calls of `ssh`, and what `ssj` wrote on stderr.

How a run works:

- `regress.sh` replaces the `ssh` of the build with a script that counts its calls and runs
  `ssj` under the name `ssh`. `ssj` tells by the answer to `-V` that the script is itself, and
  runs the real `ssh` after it in the `PATH`.
- `ssj-server` is installed for the user of the tests, who is also the user on the host, and
  `auto_install` is `never`.
- Each test runs alone, with `make t-exec LTESTS=NAME`.

| Result | Meaning |
| ------------- | ------------------------------------------------------------------------- |
| `pass` | the test passed with `ssj` as `ssh` |
| `fail` | the test failed, and `ssj` took every option that it was given |
| `unsupported` | the test failed after `ssj` refused an option of `ssh` (`-L`, `-N`, `-O`, `-s`, ...) |
| `timeout` | the test did not end within `TEST_TIMEOUT` |
| `not-client` | the test never ran `ssh`: it is about `sshd`, `ssh-keygen`, `sftp`, ... |
| `skipped` | the test skipped itself (no `sudo`, no PKCS#11 library, ...) |

The queries `-Q` and `-G`, which `ssj` passes to the real `ssh`, and the `-V` with which `ssj`
tells itself from the real one, are not counted as calls.

## Results

OpenSSH 10.6p2, `ssj` 0.4.0 (protocol 4), on Linux arm64:

| Result | Tests | Share of the 57 tests that ran `ssh` |
| ------------- | ----: | -----------------------------------: |
| `pass` | 36 | 63% |
| `fail` | 10 | 18% |
| `unsupported` | 11 | 19% |
| `timeout` | 0 | 0% |
| `not-client` | 28 | |
| `skipped` | 12 | |

The tests that pass include `connect`, `exit-status`, `exit-status-signal`, `stderr-data`,
`stderr-after-eof`, `broken-pipe`, `yes-head`, `transfer`, `rekey`, `try-ciphers`, `kextype`,
`keytype`, `cert-hostkey`, `integrity`, `percent`, `scp3`, and `proxyjump`.

### Known limits

The failures, by cause:

| Cause | Tests |
| ------------------------------------------------------------------------------ | ---------------------------------------------- |
| The shell does not get `SSH_CONNECTION` or `SSH_USER_AUTH`: the server removes `SSH_*`, since the session outlives the connection that they describe | `hostkey-agent`, `authinfo`, `proxy-connect` |
| A user with a colon (`user:style`, BSD authentication styles) is not a valid destination | `proxy-connect` |
| `-o ForwardAgent=PATH` reaches only the `ssh` of the login, not the agent forwarding of `ssj`, which takes `-A` and `SSH_AUTH_SOCK` | `agent`, `agent-restrict` |
| A forced command, or `restrict`, in `authorized_keys` runs in place of the server, which then cannot start | `key-options`, `cert-userkey`, `agent-restrict` |
| The output of `LocalCommand` goes into the channel of the protocol | `localcommand`, `host-expand` |
| The `Banner` of `sshd`, which `ssh` prints on stderr, is not shown | `banner` |

The refused options, by test:

| Option | Tests |
| -------------------------------- | ------------------------------------------------------------------------- |
| `-L`, `-R` (port forwarding) | `forwarding`, `cfgmatch`, `cfgmatchlisten`, `forward-control` |
| `-N` (a connection without a command) | `dynamic-forward`, `channel-timeout`, `connection-timeout` |
| `-O` (connection sharing) | `multiplex` |
| `-s` (subsystems) | `sftp-uri`, `forcecommand`, `match-subsystem` |

`ssh-tty` would need `-O` as well, and skips itself here anyway: it takes the `t` in
`/home/tester` for a tab.
