# Build environment for the release binaries.
# The Rust image is the official Debian 13 (trixie) variant, pinned by digest.
# Dependabot proposes new versions.
FROM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67

ENV DEBIAN_FRONTEND=noninteractive \
    CARGO_TERM_COLOR=never \
    CARGO_NET_RETRY=5

# C toolchain for aws-lc-sys and libsodium-sys-stable, plus tools the build script uses.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential cmake clang pkg-config perl git curl ca-certificates python3 \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Cargo tools used by the build. Versions come from build/versions.yml through build args.
ARG CARGO_AUDITABLE_VERSION
ARG CARGO_DENY_VERSION
ARG CARGO_AUDIT_VERSION
ARG CARGO_CYCLONEDX_VERSION
RUN cargo install --locked \
      "cargo-auditable@${CARGO_AUDITABLE_VERSION}" \
      "cargo-deny@${CARGO_DENY_VERSION}" \
      "cargo-audit@${CARGO_AUDIT_VERSION}" \
      "cargo-cyclonedx@${CARGO_CYCLONEDX_VERSION}" \
 && rm -rf /usr/local/cargo/registry

WORKDIR /src
