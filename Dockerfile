# syntax=docker/dockerfile:1
# =============================================================================
# FuzzMaxxer firmware-fuzzing pipeline — self-contained, offline-capable image.
#
#   Stage1 recon (Python/unblob) -> Stage2 engine (Rust/LibAFL-QEMU) -> Stage3 triage
#
# The per-arch fuzzing engines are COMPILED DURING `docker build` (network is
# allowed here) and baked into the image, so at ANALYSIS TIME the container runs
# FULLY OFFLINE (challenge constraint C4: firmware never leaves the box, no cloud).
#
# Build all 8 arches (~30–40 min CPU; needs ~6 GB free disk during build):
#   docker build -t fuzzmaxxer .
#
# Build only the arch(es) you need (much faster / smaller):
#   docker build --build-arg ENGINE_ARCHS="arm mipsel" -t fuzzmaxxer .
#
# Run OFFLINE on a firmware image (mount the firmware read-only + an output dir):
#   docker run --rm -it --network none \
#     -v "$PWD/firmware:/work:ro" \
#     -v "$PWD/results:/app/output" \
#     fuzzmaxxer /work/DIR-860L.bin --fuzz-budget 600 -j 4
# =============================================================================
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    LC_ALL=C \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONHASHSEED=0

# --- System packages -------------------------------------------------------
# Engine build (Rust/LibAFL-QEMU compiles a QEMU fork): clang/llvm-18, ninja,
#   cmake (libvharness_sys's build.rs shells out to it directly), glib,
#   flex/bison, pixman, pkg-config, libatomic.
# Recon: binutils (readelf/strings), unblob + extractors, binwalk, squashfs-tools.
#   erofs-utils/lziprecover/android-sdk-libsparse-utils cover unblob's
#   fsck.erofs/lziprecover/simg2img external deps (confirmed via
#   `unblob --show-external-dependencies`); jefferson and ubi_reader are
#   pulled in automatically as unblob's own Python deps, not system packages.
# Optional Mode-B shim cross-compilers (skipped by `make` if a compiler is absent).
# --mount=type=cache persists /var/cache/apt and /var/lib/apt/lists in
# BuildKit's own cache store (never part of the final image, so it doesn't
# need an `rm -rf` -- and unlike a COPY'd/RUN-baked file, it ALSO survives
# every later layer being invalidated, e.g. by the next line in this exact
# file adding a package). Without this, every Dockerfile tweak re-downloads
# the whole apt index + every package from scratch.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git build-essential pkg-config make \
      python3 python3-venv python3-dev python3-pip \
      binutils binwalk \
      llvm-18 llvm-18-dev clang-18 libclang-18-dev \
      cmake ninja-build libglib2.0-dev libglib2.0-0 flex bison \
      libpixman-1-dev zlib1g-dev libatomic1 \
      p7zip-full unar lzop lz4 zstd e2fsprogs squashfs-tools liblzo2-dev \
      erofs-utils lziprecover android-sdk-libsparse-utils \
      gcc-arm-linux-gnueabi gcc-mips-linux-gnu gcc-mipsel-linux-gnu \
      gcc-i686-linux-gnu gcc-powerpc-linux-gnu

# --- sasquatch (patched unsquashfs for non-standard/Broadcom SquashFS) ------
# Vanilla squashfs-tools can't unpack the Broadcom-variant SquashFS (LZMA,
# swapped magic "shsq"/"qshs") many router firmwares use -- unblob carves the
# chunk fine but needs `sasquatch` on PATH to actually unpack it; without it,
# Stage 1 silently walks an empty rootfs and reports 0 targets. Installed from
# the prebuilt .deb (no sasquatch source build needed in-image).
ARG SASQUATCH_RELEASE=sasquatch-v4.5.1-6
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    curl -fsSL -o /tmp/sasquatch.deb \
      "https://github.com/onekey-sec/sasquatch/releases/download/${SASQUATCH_RELEASE}/sasquatch_1.0_amd64.deb" \
    && (dpkg -i /tmp/sasquatch.deb || (apt-get update && apt-get install -y -f)) \
    && rm -f /tmp/sasquatch.deb \
    && command -v sasquatch \
    && (sasquatch -version || true)

# llvm-config + flags the engine build expects (see scripts/build-engines.sh).
ENV LLVM_CONFIG_PATH=/usr/bin/llvm-config-18 \
    CFLAGS=-Wno-error \
    RUSTFLAGS="-C link-arg=-latomic"

# --- Rust toolchain (stable; build-engines.sh uses `cargo +stable`) ---------
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
ENV PATH="/root/.cargo/bin:${PATH}"

# --- Python venv (so run.sh's bare `python3` resolves to these deps) --------
ENV VIRTUAL_ENV=/opt/venv
RUN python3 -m venv "$VIRTUAL_ENV"
ENV PATH="$VIRTUAL_ENV/bin:${PATH}"

# --- App (space-free path; QEMU's build rejects spaces in paths) -----------
WORKDIR /app
COPY . /app
RUN chmod +x run.sh scripts/build-engines.sh \
    && pip install --no-cache-dir -r requirements.txt

# --- Build + bake the engines (image is offline-ready afterwards) -----------
# CLEAN_BETWEEN=1 keeps peak build disk ~5 GB (each arch's ~4–5 GB cache is
# deleted after its ~17 MB binary is collected into /root/firmfuzz-engines,
# where the orchestrator discovers engines). `touch` makes the engines newer
# than the copied source so the freshness gate never tries to rebuild at
# (offline) run time.
#
# libafl_qemu's build.rs independently `git fetch --depth 1`s QEMU's own
# source (github.com/AFLplusplus/qemu-libafl-bridge) per arch token; with
# CLEAN_BETWEEN=1 deleting each token's cache, that's normally one fetch of a
# large repo PER arch (8x in a full build) -- the same class of large-clone
# flakiness sasquatch's dependency hit above. build-engines.sh now points
# LIBAFL_QEMU_CLONE_DIR at a directory outside the per-token caches so all 8
# arches share one fetch; it's removed below once every arch is built.
#
# --mount=type=cache on the cargo registry/git dirs and on /root/tokbuild
# (BUILD_ROOT) persists them in BuildKit's cache store ACROSS SEPARATE
# `docker build` runs -- independent of Docker's own layer cache, so it
# survives even when an earlier layer (e.g. the apt-get package list above)
# changes and would otherwise force a full from-scratch recompile. This is
# the fix for the exact failure mode a missing build dep (cmake, previously
# sasquatch) causes: every crate already downloaded/compiled before the
# failing one would otherwise be thrown away on every single retry.
# CLEAN_BETWEEN=1 still deletes each token's OWN CARGO_TARGET_DIR right
# after collecting its binary (keeps peak disk bounded within one run), so
# per-arch compiled objects don't persist across runs either way -- what
# this buys back is the expensive, flake-prone PART: crates.io downloads
# and the large qemu-libafl-bridge source fetch, not full re-linking.
ARG ENGINE_ARCHS="arm armeb mips mipsel i386 ppc x86_64 aarch64"
RUN --mount=type=cache,target=/root/.cargo/registry,sharing=locked \
    --mount=type=cache,target=/root/.cargo/git,sharing=locked \
    --mount=type=cache,target=/root/tokbuild,sharing=locked \
    CLEAN_BETWEEN=1 scripts/build-engines.sh ${ENGINE_ARCHS} \
    && (make -C Stage2-engine/shims || true) \
    && touch /root/firmfuzz-engines/firmfuzz-engine-*
    # NOTE: deliberately NOT rm -rf'ing tokbuild/.qemu-libafl-bridge-cache
    # here -- /root/tokbuild is a cache MOUNT now, not a real image layer,
    # so nothing here ever reaches the final image either way, and deleting
    # it would just throw away the one fetch we're trying to keep reusable
    # across builds.

# --- Entrypoint ------------------------------------------------------------
# run.sh forwards all args to orchestrator.py; the firmware path is the 1st arg.
# Use `docker run -it` for the Rich TUI; without a TTY it falls back to headless.
ENTRYPOINT ["./run.sh"]
CMD ["--help"]
