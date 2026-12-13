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

The workflow `OpenSSH regress` runs every test on Linux arm64 for each pull request and push to
`main`, adds the summary to the run, and keeps the results as an artifact. It fails when a test
fails or does not end in time and is not in `known-failures`, whose comments give the causes:

```shell
python3 tests/openssh/check_failures.py \
    target/openssh-regress/results.tsv tests/openssh/known-failures
```

How a run works:

- `regress.sh` replaces the `ssh` of the build with a script that counts its calls and runs
  `ssj` under the name `ssh`. `ssj` tells by the answer to `-V` that the script is itself, and
  runs the real `ssh` after it in the `PATH`, which the image installs in `/usr/local/bin`, where
  a shell on the host finds it too.
- `ssj-server` is installed for the user of the tests, who is also the user on the host, and
  `SSJ_AUTO_INSTALL` is `never`.
- `ssj-server` follows the config of the sshd of the tests (`sshd_config` in its `server.toml` is
  `regress/sshd_proxy`, which the logins go through): its `AcceptEnv` and its `Subsystem` lines.
- Each test runs alone, with `make t-exec LTESTS=NAME`.

| Result | Meaning |
| ------------ | ------------------------------------------------------------------------------- |
| `pass` | the test passed with `ssj` as `ssh` |
| `fail` | the test failed |
| `timeout` | the test did not end within `TEST_TIMEOUT` |
| `passed-on` | the test passed, and `ssj` passed each of its calls on to the real `ssh` |
| `not-client` | the test never ran `ssh`: it is about `sshd`, `ssh-keygen`, `sftp`, ... |
| `skipped` | the test skipped itself (no `sudo`, no PKCS#11 library, ...) |

For an option or a setting that it does not take yet (see "OPTIONS FOR THE REAL SSH" in
`man ssj`), `ssj` runs the real `ssh` in its own process. The real `ssh` in the image is a script
that notes such a call when its process is one of a call of `ssj`, and `results.tsv` counts these
calls apart. The queries `-Q` and `-G`, and the `-V` with which `ssj` tells itself from the real
one, are not counted as calls.

## Results

OpenSSH 10.6p2, `ssj` 0.4.0 (protocol 4), on Linux arm64:

| Result | Tests | Share of the 55 tests that ran `ssj` |
| ------------ | ----: | -----------------------------------: |
| `pass` | 46 | 82% |
| `fail` | 10 | 18% |
| `timeout` | 0 | |
| `passed-on` | 1 | |
| `not-client` | 28 | |
| `skipped` | 12 | |

The tests that pass include `connect`, `exit-status`, `exit-status-signal`, `stderr-data`,
`stderr-after-eof`, `broken-pipe`, `yes-head`, `transfer`, `rekey`, `try-ciphers`, `kextype`,
`keytype`, `cert-hostkey`, `integrity`, `envpass`, `agent`, `percent`, `scp3`, `proxyjump`,
`forwarding`, `dynamic-forward`, `cfgmatch`, and `match-subsystem`. `sftp-uri` is `passed-on`:
its host allows only SFTP (`ForceCommand internal-sftp`), so the real `ssh` asks sshd.

### Known limits

The failures, by cause:

| Cause | Tests |
| ------------------------------------------------------------------------------ | ---------------------------------------------- |
| The shell does not get `SSH_USER_AUTH`: sshd removes its file when the login that started the session ends | `authinfo` |
| A forced command, or `restrict`, in `authorized_keys` or `ForceCommand` in `sshd_config` runs in place of the server, which then cannot start | `key-options`, `cert-userkey`, `agent-restrict`, `forcecommand` |
| A command keeps running when its connection ends, so the `ChannelTimeout` of sshd does not end it | `channel-timeout` |
| `ssj-server` follows the forwarding rules of `sshd_config`, but cannot read those of the key of the login in `authorized_keys` (`permitopen=`, `permitlisten=`, `no-port-forwarding`, `restrict`) | `cfgmatchlisten`, `forward-control` |
| The master of `-M` is `ssj`, whose session the `UnusedConnectionTimeout` of sshd does not end | `connection-timeout` |
| The master of `-M` is `ssj`, which has no connection of SSH whose algorithms `-O conninfo` could name, and which refuses `-O proxy` | `multiplex` |

`ssh-tty` skips itself here: it takes the `t` in `/home/tester` for a tab.
