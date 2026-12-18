# syntax=docker/dockerfile:1
# build: compile here, for any one platform. prebuilt: use the release binaries in dist/ (CI, multi-arch).
ARG PALISADE_BINARY=build

# ---- build ----
# Static musl binary: the runtime image then needs no libc, libgcc or OpenSSL.
# nosemgrep: dockerfile.audit.dockerfile-source-not-pinned, dockerfile.audit.dockerfile-source-not-pinned.dockerfile-source-not-pinned -- floating tags (:latest, major tags) by policy
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY dashboards ./dashboards
COPY examples/host-checks ./examples/host-checks
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && \
    install -D -m 0555 target/release/palisade /out/palisade && \
    install -d -m 0700 /out/data

# ---- prebuilt: the static binary CI built for this platform, checked against its sum ----
# Runs on the build machine; nothing is emulated.
# nosemgrep: dockerfile.audit.dockerfile-source-not-pinned, dockerfile.audit.dockerfile-source-not-pinned.dockerfile-source-not-pinned, dockerfile.best-practice.avoid-platform-with-from, dockerfile.best-practice.avoid-platform-with-from.avoid-platform-with-from -- floating tags by policy; cross-build stage on purpose
FROM --platform=$BUILDPLATFORM alpine:3 AS prebuilt
ARG TARGETARCH
WORKDIR /dist
COPY dist/ ./
RUN case "$TARGETARCH" in amd64) a=x86_64 ;; arm64) a=aarch64 ;; \
      *) echo "no prebuilt palisade binary for $TARGETARCH" >&2; exit 1 ;; esac && \
    sha256sum -c "palisade-$a.sha256" && \
    install -D -m 0555 "palisade-$a" /out/palisade && \
    install -d -m 0700 /out/data

# nosemgrep: dockerfile.best-practice.missing-image-version, dockerfile.best-practice.missing-image-version.missing-image-version -- a build stage alias, not an image
FROM ${PALISADE_BINARY} AS bin

# ---- runtime: no shell, no package manager, no shared libraries ----
# nosemgrep: dockerfile.audit.dockerfile-source-not-pinned, dockerfile.audit.dockerfile-source-not-pinned.dockerfile-source-not-pinned -- floating tags (:latest, major tags) by policy
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=bin --chown=0:0 /out/palisade /app/palisade
# Same UID/GID as the Java image, so existing volumes keep working.
# A fresh named volume mounted here starts with this owner and mode, so compose needs no chown.
COPY --from=bin --chown=10001:10001 /out/data /app/data
VOLUME ["/app/data"]
USER 10001:10001
ENV LISTEN_ADDR=0.0.0.0:8080 DATA_DIR=/app/data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/palisade", "healthcheck"]
ENTRYPOINT ["/app/palisade"]
CMD ["serve"]
