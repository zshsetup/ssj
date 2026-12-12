# OpenSSH portable, built with its regress tests, for tests/openssh/run.sh.
FROM debian:bookworm
ARG OPENSSH_TAG=V_10_6_P2
RUN apt-get update && apt-get install -y --no-install-recommends \
        autoconf automake build-essential ca-certificates git libssl-dev zlib1g-dev \
        procps psmisc netcat-openbsd openssl \
    && rm -rf /var/lib/apt/lists/*
# the tests run as a user of their own, with a shell that ssj-server can start
RUN useradd -m -s /bin/bash tester && useradd -r -d /var/empty -s /usr/sbin/nologin sshd \
    && mkdir -p /var/empty && chmod 755 /var/empty
USER tester
WORKDIR /home/tester
RUN git clone --depth 1 --branch "$OPENSSH_TAG" https://github.com/openssh/openssh-portable.git \
    && cd openssh-portable && autoreconf && ./configure --without-zlib-version-check \
    && make -j"$(nproc)" && make regress-prep regress-binaries
# the real ssh where a system has it, also in the PATH of a session, behind a script that tells
# the calls that ssj passes on: regress.sh puts a wrapper for ssj in place of the one of the build
USER root
RUN install -D -m 755 /home/tester/openssh-portable/ssh /usr/local/libexec/ssh
COPY real-ssh.sh /usr/local/bin/ssh
USER tester
