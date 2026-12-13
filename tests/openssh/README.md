# OpenSSH regress tests with ssj as ssh

Runs the regress tests of OpenSSH portable with `ssj` in place of `ssh`, to show which uses of
`ssh` work through `ssj`.

## Prerequisites

- Docker
- About 2 GB of disk and 15 minutes per run

## Usage

```shell
tests/openssh/run.sh                      # all tests of LTESTS
tests/openssh/run.sh connect exit-status  # some tests
```

| Variable | Default | Meaning |
| --------------- | -------------------- | ----------------------------------------- |
| `OPENSSH_TAG` | `V_10_6_P2` | OpenSSH release whose tests and `ssh` run |
| `BUILD` | `1` | build `ssj` first; `0` reuses the build |
| `TARGET_VOLUME` | `ssj-target-openssh` | Docker volume with the build |
| `TEST_TIMEOUT` | `600` | seconds per test |

Results go to `target/openssh-regress`: `results.tsv`, `summary.md`, and per test its log, the
`ssh` calls, and the stderr of `ssj`. The workflow `OpenSSH regress` fails on a failure that is
not in `known-failures`:

```shell
python3 tests/openssh/check_failures.py \
    target/openssh-regress/results.tsv tests/openssh/known-failures
```

`regress.sh` replaces the `ssh` of the build with a script that runs `ssj`, with `ssj-server`
installed and following the `sshd_config` of the tests. Each test runs alone.

| Result | Meaning |
| ------------ | --------------------------------------------------- |
| `pass` | passed with `ssj` as `ssh` |
| `fail` | failed |
| `timeout` | did not end within `TEST_TIMEOUT` |
| `passed-on` | passed, with every call passed on to the real `ssh` |
| `not-client` | never ran `ssh` |
| `skipped` | skipped itself |

## Results

OpenSSH 10.6p2, `ssj` 0.4.0, on Linux arm64:

| Result | Tests |
| ------------ | ----: |
| `pass` | 46 |
| `fail` | 10 |
| `timeout` | 0 |
| `passed-on` | 1 |
| `not-client` | 28 |
| `skipped` | 12 |

The failures by cause:

| Cause | Tests |
| ----------------------------------------------------------------------- | --------------------------------------------------------------- |
| sshd removes the `SSH_USER_AUTH` file when the login ends | `authinfo` |
| a forced command runs instead of the server | `key-options`, `cert-userkey`, `agent-restrict`, `forcecommand` |
| a command outlives its connection, so `ChannelTimeout` does not end it | `channel-timeout` |
| `ssj-server` cannot read the forwarding options of `authorized_keys` | `cfgmatchlisten`, `forward-control` |
| `UnusedConnectionTimeout` does not end the session of an `ssj` master | `connection-timeout` |
| an `ssj` master has no SSH algorithms to report, and refuses `-O proxy` | `multiplex` |
