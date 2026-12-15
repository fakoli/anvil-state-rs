# Multi-stage, multi-architecture (linux/amd64, linux/arm64) hardened OCI image for
# Anvil State RS (`anvil-rs` + embedded Web Workbench, v0.4 R005 / T005).
#
# Base images are digest-pinned multi-arch OCI indexes (Debian 13 Trixie slim + Rust 1.98).
# The runtime stage excludes Node.js, Python, Rust/C build toolchains, agent CLIs, and credentials.

FROM --platform=$BUILDPLATFORM rust:1.98-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7 AS builder

ARG BUILDARCH
ARG TARGETARCH

WORKDIR /src

# Install minimal build prerequisites for bundled SQLite (`libsqlite3-sys`) and TLS (`aws-lc-sys`).
# Cross-compilers are installed only when TARGETARCH != BUILDARCH.
RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    case "${TARGETARCH}" in \
        amd64) rust_target="x86_64-unknown-linux-gnu"; cross_pkgs="gcc-x86-64-linux-gnu g++-x86-64-linux-gnu libc6-dev-amd64-cross" ;; \
        arm64) rust_target="aarch64-unknown-linux-gnu"; cross_pkgs="gcc-aarch64-linux-gnu g++-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
        *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    if [ "${TARGETARCH}" != "${BUILDARCH}" ]; then \
        apt-get install -y --no-install-recommends cmake make pkg-config ${cross_pkgs}; \
        rustup target add "${rust_target}"; \
    else \
        apt-get install -y --no-install-recommends cmake make pkg-config; \
    fi; \
    rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY skills/anvil/SKILL.md ./skills/anvil/SKILL.md
COPY apps/web/dist ./apps/web/dist

RUN set -eux; \
    if [ "${TARGETARCH}" = "${BUILDARCH}" ]; then \
        cargo build --locked --release -p anvil-cli --bin anvil-rs; \
        install -D -m 0755 target/release/anvil-rs /out/anvil-rs; \
    else \
        case "${TARGETARCH}" in \
            amd64) \
                rust_target="x86_64-unknown-linux-gnu"; \
                export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="x86_64-linux-gnu-gcc"; \
                export CC_x86_64_unknown_linux_gnu="x86_64-linux-gnu-gcc"; \
                export CXX_x86_64_unknown_linux_gnu="x86_64-linux-gnu-g++"; \
                export AR_x86_64_unknown_linux_gnu="x86_64-linux-gnu-ar"; \
                ;; \
            arm64) \
                rust_target="aarch64-unknown-linux-gnu"; \
                export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="aarch64-linux-gnu-gcc"; \
                export CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc"; \
                export CXX_aarch64_unknown_linux_gnu="aarch64-linux-gnu-g++"; \
                export AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar"; \
                ;; \
            *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
        esac; \
        cargo build --locked --release --target "${rust_target}" -p anvil-cli --bin anvil-rs; \
        install -D -m 0755 "target/${rust_target}/release/anvil-rs" /out/anvil-rs; \
    fi

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime

LABEL org.opencontainers.image.title="Anvil State RS" \
      org.opencontainers.image.description="Hardened single-binary Rust event-sourced project-state engine and embedded Web Workbench" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.source="https://github.com/fakoli/anvil-state-rs"

# Leaf runtime image: force-purging git's Perl and manpage dependencies keeps the image
# within the 60 MiB compressed budget (scripts/container_acceptance.py); not intended for
# downstream apt-get extension.
RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates git; \
    purge_pkgs="$(dpkg-query -W -f='${Package}\n' 'perl' 'perl-modules-*' 'libperl*' 'liberror-perl' 'git-man' 'libgdbm*' 2>/dev/null || true)"; \
    if [ -n "${purge_pkgs}" ]; then \
        dpkg --purge --force-depends ${purge_pkgs}; \
    fi; \
    find /usr/share/doc -depth -type f ! -name copyright -delete 2>/dev/null || true; \
    rm -rf \
        /usr/bin/scalar \
        /usr/lib/git-core/scalar \
        /usr/lib/git-core/git-daemon \
        /usr/lib/git-core/git-imap-send \
        /usr/lib/git-core/git-http-backend \
        /usr/lib/git-core/git-http-push \
        /usr/lib/git-core/git-http-fetch \
        /usr/lib/git-core/git-shell \
        /usr/lib/git-core/git-sh-i18n--envsubst \
        /usr/share/man/* \
        /usr/share/locale/* \
        /var/lib/apt/lists/* \
        /tmp/* \
        /var/tmp/*; \
    git --version; \
    groupadd --gid 10001 --system anvil; \
    useradd --uid 10001 --gid 10001 --system --home-dir /var/lib/anvil --shell /usr/sbin/nologin anvil; \
    install -d -o 10001 -g 10001 -m 0700 /var/lib/anvil; \
    install -d -o 10001 -g 10001 -m 0755 /workspaces

COPY --from=builder --chmod=0755 /out/anvil-rs /usr/local/bin/anvil-rs

ENV HOME=/var/lib/anvil \
    ANVIL_RS_HOME=/var/lib/anvil \
    ANVIL_WEB_BROWSE_ROOT=/workspaces \
    ANVIL_WEB_PORT=8780

WORKDIR /workspaces
USER 10001:10001
EXPOSE 8780
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/anvil-rs", "web", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/anvil-rs"]
CMD ["web", "--host", "0.0.0.0", "--port", "8780", "--allow-non-loopback", "--browse-root", "/workspaces"]
