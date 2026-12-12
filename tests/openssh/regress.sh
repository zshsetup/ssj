#!/bin/bash
# Runs the regress tests of OpenSSH with ssj in place of ssh, one test at a time, inside the
# container of tests/openssh/run.sh.
#
#   regress.sh OUT [TEST...]
#
# SSJ_PROTOCOL is the protocol of the build in /target/release, which names the server file.
# OUT gets results.tsv (test, result, calls of ssj, calls passed to the real ssh, seconds) and a
# directory with the log of each test. Without TEST every test of LTESTS in regress/Makefile runs. A result is
#   pass          the test passed
#   fail          the test failed, and ssj took every option that it was given
#   unsupported   the test failed after ssj refused an option of ssh (-L, -N, ...)
#   passed-on     the test passed, and ran ssh only with -s, which ssj passes to the real ssh
#   not-client    the test never ran ssh: it is about sshd, ssh-keygen, ssh-agent, ...
#   skipped       the test skipped itself (no sudo, no PKCS#11 library, ...)
#   timeout       the test did not end within TEST_TIMEOUT seconds
set -u
out=$1
shift
build=$HOME/openssh-portable
mkdir -p "$out/logs"

# the real ssh is in /usr/local/bin (see the Dockerfile), and the one in the build directory
# becomes a wrapper that counts its calls and keeps what ssj says on stderr. ssj, run as ssh, runs
# the next ssh in PATH after itself.
mkdir -p "$HOME/ssj/bin"
cp /target/release/ssj "$HOME/ssj/bin/ssj"
ln -sf ssj "$HOME/ssj/bin/ssh"
export PATH="$HOME/ssj/bin:$PATH"
# test-exec.sh runs `ssh -Q` to set up every test, which ssj passes to the real ssh, and ssj asks
# each ssh before it in PATH for -V to skip itself, so neither counts as a call. A call with -s
# (sftp, scp) goes to the real ssh as well, and counts apart.
cat > "$build/ssh" <<'WRAPPER'
#!/bin/bash
kind=calls
for word in "$@"; do
    case $word in
        -Q*|-G*|-V) kind=query ;;
        -s) [ "$kind" = query ] || kind=passed ;;
    esac
done
case $kind in
    calls) printf '%s\n' "$*" >> "${SSJ_REGRESS_CALLS:-/dev/null}" ;;
    passed) printf '%s\n' "$*" >> "${SSJ_REGRESS_PASSED:-/dev/null}" ;;
esac
exec -a ssh "$HOME/ssj/bin/ssj" "$@" 2> >(tee -a "${SSJ_REGRESS_ERRORS:-/dev/null}" >&2)
WRAPPER
chmod 755 "$build/ssh"

# the server that ssj starts on the host, which is this container as the same user
data=$HOME/.local/share/ssj/bin
mkdir -p "$data" "$HOME/.config/ssj"
cp /target/release/ssj-server "$data/ssj-server-p$SSJ_PROTOCOL"
chmod 700 "$data/ssj-server-p$SSJ_PROTOCOL"
# test-exec.sh puts the build directory first in PATH, where ssh is the wrapper: ssj finds out
# by its answer to -V that the wrapper is ssj, and runs the real ssh after it.
printf 'auto_install = "never"\n' > "$HOME/.config/ssj/client.toml"
chmod 600 "$HOME/.config/ssj/client.toml"

if [ $# -eq 0 ]; then
    # the words of LTESTS, which spans lines that end in a backslash
    # shellcheck disable=SC2046 # the words are split on purpose
    set -- $(sed -n '/^LTESTS=/,/[^\\]$/p' "$build/regress/Makefile" | sed 's/^LTESTS=//; s/\\//g')
fi

printf 'test\tresult\tcalls\tpassed\tseconds\n' > "$out/results.tsv"
for test in "$@"; do
    calls=$out/logs/$test.calls
    passed=$out/logs/$test.passed
    errors=$out/logs/$test.errors
    : > "$calls"
    : > "$passed"
    : > "$errors"
    start=$(date +%s)
    SSJ_REGRESS_CALLS=$calls SSJ_REGRESS_PASSED=$passed SSJ_REGRESS_ERRORS=$errors \
        timeout "${TEST_TIMEOUT:-600}" make -C "$build" t-exec LTESTS="$test" \
        > "$out/logs/$test.log" 2>&1
    status=$?
    seconds=$(( $(date +%s) - start ))
    count=$(wc -l < "$calls")
    passed_on=$(wc -l < "$passed")
    if [ "$status" = 0 ]; then
        result=pass
    elif [ "$status" = 124 ]; then
        result=timeout
    elif [ "$count" = 0 ] && [ "$passed_on" = 0 ]; then
        result=not-client
    elif grep -q 'is not supported; use ssh' "$errors"; then
        result=unsupported
    else
        result=fail
    fi
    # a test that passes without ssj says nothing about it either
    if [ "$result" = pass ] && [ "$count" = 0 ]; then
        if [ "$passed_on" = 0 ]; then result=not-client; else result="passed-on"; fi
    fi
    grep -q '^SKIPPED' "$out/logs/$test.log" && result=skipped
    printf '%s\t%s\t%s\t%s\t%s\n' "$test" "$result" "$count" "$passed_on" "$seconds" | tee -a "$out/results.tsv"
    # the logs of the tests, which the next test would overwrite
    cp "$build"/regress/failed-*.log "$out/logs/" 2>/dev/null
    rm -f "$build"/regress/failed-*.log
    pkill -u tester -f 'sshd|ssj-server' 2>/dev/null
done
exit 0
