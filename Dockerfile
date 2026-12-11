# syntax=docker/dockerfile:1

# Build stage: compile the two binaries this repo produces (`rbw` and
# `rbw-agent`, both under src/bin/) with plain cargo. The version pinned
# here should track Cargo.toml's `rust-version` (MSRV); bump both together.
FROM rust:1.100-bookworm AS chef
RUN cargo install cargo-chef --locked --version 0.1.78
WORKDIR /build

# cargo-chef splits dependency compilation into its own layer, keyed only on
# the dependency graph, so CI's layer cache (type=gha) can skip rebuilding
# dependencies when only rbw's own sources change.
FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /build/recipe.json recipe.json
# The vendored hybrid-passkey library is a path dependency (an optional one,
# but cargo still needs its manifest to resolve the workspace).
COPY vendor ./vendor
# --no-default-features: this drops the `clipboard` cargo feature (arboard),
# which otherwise pulls in wayland-data-control system deps at build time.
# A container has no clipboard/display to speak of, so there's nothing for
# that feature to do here anyway - dropping it keeps the build stage free of
# libxkbcommon/wayland-client headers and their transitive build deps.
RUN cargo chef cook --release --no-default-features --recipe-path recipe.json --bin rbw --bin rbw-agent

COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --no-default-features --bin rbw --bin rbw-agent \
    && install -Dm755 target/release/rbw /out/usr/bin/rbw \
    && install -Dm755 target/release/rbw-agent /out/usr/bin/rbw-agent

# Runtime stage: debian-slim rather than alpine or distroless, because rbw
# needs a real pinentry program on PATH for interactive password/passphrase
# prompts ([package.metadata.deb] depends = "pinentry" in Cargo.toml is the
# same signal upstream's .deb packaging relies on) and pinentry's usual
# implementations are readily available and well-tested on Debian; distroless
# has no package manager to add one, and alpine's pinentry story is
# comparatively thin. `pinentry-curses` gives a working prompt out of the
# box in a plain terminal/`docker run -it`; swap in pinentry-gnome3/
# pinentry-qt etc. at the image-build layer if a GUI prompt is ever wanted
# instead. Callers that only ever use `--stdin`/non-interactive flows don't
# need this, but it's kept so interactive use isn't silently broken.
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates \
       pinentry-curses \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/usr/bin/rbw /usr/bin/rbw
COPY --from=build /out/usr/bin/rbw-agent /usr/bin/rbw-agent

ENTRYPOINT ["/usr/bin/rbw"]
CMD ["--help"]
