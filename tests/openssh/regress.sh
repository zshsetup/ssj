#!/bin/bash
# Runs the OpenSSH regress tests with ssj as ssh, one at a time, in the container of run.sh.
#
#   regress.sh OUT [TEST...]
#
# SSJ_PROTOCOL names the server file. OUT gets results.tsv and the logs of each test.
set -u
out=$1
shift
build=$HOME/openssh-portable
mkdir -p "$out/logs"

# the ssh of the build becomes a wrapper that logs its calls and the stderr of ssj.
mkdir -p "$HOME/ssj/bin"
cp /target/release/ssj "$HOME/ssj/bin/ssj"
ln -sf ssj "$HOME/ssj/bin/ssh"
export PATH="$HOME/ssj/bin:$PATH"
# queries are not calls. A call starts with its pid, by which real-ssh.sh tells it was passed on.
cat > "$build/ssh" <<'WRAPPER'
#!/bin/bash
query=
for word in "$@"; do
    case $word in -Q*|-G*|-V) query=1 ;; esac
done
[ -n "$query" ] || printf '%s %s\n' "$$" "$*" >> "${SSJ_REGRESS_CALLS:-/dev/null}"
exec -a ssh "$HOME/ssj/bin/ssj" "$@" 2> >(tee -a "${SSJ_REGRESS_ERRORS:-/dev/null}" >&2)
WRAPPER
chmod 755 "$build/ssh"

# the host is this container, as the same user
data=$HOME/.local/share/ssj/bin
mkdir -p "$data" "$HOME/.config/ssj"
cp /target/release/ssj-server "$data/ssj-server-p$SSJ_PROTOCOL"
chmod 700 "$data/ssj-server-p$SSJ_PROTOCOL"
export SSJ_AUTO_INSTALL=never
# ssj-server follows the sshd config of the tests.
printf 'sshd_config = "%s/regress/sshd_proxy"\n' "$build" > "$HOME/.config/ssj/server.toml"
chmod 600 "$HOME/.config/ssj/server.toml"

if [ $# -eq 0 ]; then
    # LTESTS spans lines that end in a backslash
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
    passed_on=$(wc -l < "$passed")
    count=$(( $(wc -l < "$calls") - passed_on ))
    if [ "$status" = 0 ]; then
        result=pass
    elif [ "$status" = 124 ]; then
        result='timeout'
    elif [ "$count" = 0 ] && [ "$passed_on" = 0 ]; then
        result=not-client
    else
        result=fail
    fi
    # a test that passes without calling ssj says nothing about it
    if [ "$result" = pass ] && [ "$count" = 0 ]; then
        if [ "$passed_on" = 0 ]; then result=not-client; else result="passed-on"; fi
    fi
    grep -q '^SKIPPED' "$out/logs/$test.log" && result=skipped
    printf '%s\t%s\t%s\t%s\t%s\n' "$test" "$result" "$count" "$passed_on" "$seconds" | tee -a "$out/results.tsv"
    # the next test would overwrite the logs
    cp "$build"/regress/failed-*.log "$out/logs/" 2>/dev/null
    rm -f "$build"/regress/failed-*.log
    pkill -u tester -f 'sshd|ssj-server' 2>/dev/null
done
exit 0
