#!/bin/sh
# Runs the regress tests of OpenSSH with ssj in place of ssh, in a container, and writes a summary.
#
#   tests/openssh/run.sh [TEST...]
#
#   OPENSSH_TAG=V_10_6_P2            the release of OpenSSH whose tests run, and whose ssh ssj runs
#   BUILD=1                          build ssj and ssj-server first (default), 0 to reuse the build
#   TARGET_VOLUME=ssj-target-openssh the docker volume with the build
#   TEST_TIMEOUT=600                 seconds for one test
#
# The results go to target/openssh-regress: results.tsv, summary.md, and the logs of each test.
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
    # the same system as the tests, so that the binaries find their libraries. A failed build
    # ends the run, since the tests would run the binaries of an earlier build. One binary at a
    # time: two links with fat LTO at once can run the container out of memory.
    docker run --rm -v "$PWD":/src:ro -v "$TARGET_VOLUME":/target -e CARGO_TARGET_DIR=/target \
        -w /src rust:bookworm sh -c \
        'cargo build --quiet --release -p ssj-server && cargo build --quiet --release -p ssj-client'
fi

rm -rf "$out"
mkdir -p "$out"
# the directory belongs to the user of the tests in the container
chmod 777 "$out"
docker run --rm -v "$PWD/tests/openssh/regress.sh":/regress.sh:ro \
    -v "$TARGET_VOLUME":/target:ro -v "$PWD/$out":/out \
    -e SSJ_PROTOCOL="$protocol" -e TEST_TIMEOUT="${TEST_TIMEOUT:-600}" \
    "$image" /regress.sh /out "$@"

python3 tests/openssh/summary.py "$out/results.tsv" "$OPENSSH_TAG" > "$out/summary.md"
cat "$out/summary.md"
