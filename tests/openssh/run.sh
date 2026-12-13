#!/bin/sh
# Runs the OpenSSH regress tests with ssj as ssh in a container (see README.md).
#
#   tests/openssh/run.sh [TEST...]
set -e
cd "$(dirname "$0")/../.."
OPENSSH_TAG=${OPENSSH_TAG:-V_10_6_P2}
BUILD=${BUILD:-1}
TARGET_VOLUME=${TARGET_VOLUME:-ssj-target-openssh}
image=ssj-openssh-regress:$OPENSSH_TAG
out=target/openssh-regress
protocol=$(sed -n 's/^pub const PROTOCOL: u16 = \([0-9]*\);/\1/p' crates/ssj-proto/src/lib.rs)

docker build -q --build-arg OPENSSH_TAG="$OPENSSH_TAG" -t "$image" tests/openssh >/dev/null
if [ "$BUILD" = 1 ]; then
    # the system of the tests, for its libraries. One binary at a time, since two fat LTO links
    # can run out of memory.
    docker run --rm -v "$PWD":/src:ro -v "$TARGET_VOLUME":/target -e CARGO_TARGET_DIR=/target \
        -w /src rust:bookworm sh -c \
        'cargo build --quiet --release -p ssj-server && cargo build --quiet --release -p ssj-client'
fi

rm -rf "$out"
mkdir -p "$out"
# writable by the test user of the container
chmod 777 "$out"
docker run --rm -v "$PWD/tests/openssh/regress.sh":/regress.sh:ro \
    -v "$TARGET_VOLUME":/target:ro -v "$PWD/$out":/out \
    -e SSJ_PROTOCOL="$protocol" -e TEST_TIMEOUT="${TEST_TIMEOUT:-600}" \
    "$image" /regress.sh /out "$@"

python3 tests/openssh/summary.py "$out/results.tsv" "$OPENSSH_TAG" > "$out/summary.md"
cat "$out/summary.md"
