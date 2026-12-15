# The Happy Sandboxes image: Linux with happy-supervisor baked in, laid out as a sudo install.sh
# lays out a system install, and happy-sandbox-start, which joins the control plane on the first
# start and reconnects with the stored node token on every later one (README.md).
#
#   docker build --build-arg HAPPY_SUPERVISOR_VERSION=<version> deploy/sandbox-image
#
# A draft: see README.md for what is and is not verified.

FROM debian:13-slim AS release
ARG HAPPY_SUPERVISOR_VERSION=
ARG HAPPY_INSTALL_BASE=https://get.happy.engineering
RUN apt-get update -q \
    && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends \
        ca-certificates curl minisign \
    && rm -rf /var/lib/apt/lists/*
COPY fetch-release.sh /usr/local/bin/fetch-release
# SHA256SUMS against the release key, both binaries against SHA256SUMS, as install.sh checks them.
RUN HAPPY_INSTALL_BASE="$HAPPY_INSTALL_BASE" fetch-release /release "$HAPPY_SUPERVISOR_VERSION"

FROM debian:13-slim
# bubblewrap sandboxes commands (docs/install.md, Linux); the rest is what agents' work expects of
# a fresh computer. System access (root) installs anything else.
RUN apt-get update -q \
    && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends \
        bubblewrap ca-certificates curl git openssh-client procps \
        build-essential python3 unzip xz-utils less \
    && rm -rf /var/lib/apt/lists/*
# The workload user, as install.sh creates it: no login shell, a home of its own, no groups that
# amount to root.
RUN useradd --system --create-home --home-dir /home/happy-workload \
        --shell /usr/sbin/nologin happy-workload
# Boot checks the supervisor again against the keys compiled into it and stores it as the current
# version, so the first start downloads nothing. No state directory is made here: each machine
# makes its own installation ID at its first start.
COPY --from=release /release /tmp/release
RUN install -m 755 "/tmp/release/happy-supervisor-boot-linux-$(uname -m)" \
        /usr/local/bin/happy-supervisor-boot \
    && happy-supervisor-boot install --dir /usr/local/lib/happy-supervisor \
        --version "$(cat /tmp/release/VERSION)" --from /tmp/release \
    && printf '%s\n' '#!/bin/sh' \
        '# happy-supervisor as the service runs it: the current version under happy-supervisor-boot,' \
        '# verified before it runs (docs/boot.md).' \
        'exec /usr/local/bin/happy-supervisor-boot exec --dir /usr/local/lib/happy-supervisor -- "$@"' \
        >/usr/local/bin/happy-supervisor \
    && chmod 755 /usr/local/bin/happy-supervisor \
    && rm -rf /tmp/release
COPY --chmod=755 happy-sandbox-start /usr/local/bin/happy-sandbox-start
# Root: happy-sandbox-start runs the supervisor as root and its work as happy-workload. No
# ENTRYPOINT: on Namespace the plugin's service runs happy-sandbox-start (README.md); elsewhere,
# name it as the command.
USER root
