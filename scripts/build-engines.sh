#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENGINE_CRATE="$ROOT/Stage2-engine"

ALL_TOKENS=(arm armeb mips mipsel i386 ppc x86_64 aarch64)
TOKENS=("$@")
[ ${#TOKENS[@]} -eq 0 ] && TOKENS=("${ALL_TOKENS[@]}")

BUILD_ROOT="${BUILD_ROOT:-$HOME/tokbuild}"
OUT_DIR="${OUT_DIR:-$HOME/firmfuzz-engines}"
CLEAN_BETWEEN="${CLEAN_BETWEEN:-0}"
CARGO="${CARGO:-cargo +stable}"

export LLVM_CONFIG_PATH="${LLVM_CONFIG_PATH:-/usr/bin/llvm-config-18}"
export CFLAGS="${CFLAGS:--Wno-error}"
export RUSTFLAGS="${RUSTFLAGS:--C link-arg=-latomic}"

# libafl_qemu's build.rs does its own `git fetch --depth 1` of QEMU's source
# (github.com/AFLplusplus/qemu-libafl-bridge) inside each token's own
# CARGO_TARGET_DIR. Left unset, that means one fresh fetch of that (large)
# repo PER TOKEN -- worse with CLEAN_BETWEEN=1, which deletes each token's
# CARGO_TARGET_DIR right after collecting its binary, so every arch re-fetches
# from scratch. Pointing LIBAFL_QEMU_CLONE_DIR at one directory OUTSIDE
# BUILD_ROOT's per-token dirs makes every token share a single fetch instead
# (libafl_qemu_build skips re-fetching when QEMU_REVISION already matches),
# cutting a possibly-flaky network fetch from 8x down to 1x per build.
export LIBAFL_QEMU_CLONE_DIR="${LIBAFL_QEMU_CLONE_DIR:-$BUILD_ROOT/.qemu-libafl-bridge-cache}"

mkdir -p "$OUT_DIR"
printf '[build-engines] tokens: %s\n' "${TOKENS[*]}"
printf '[build-engines] out: %s   build-root: %s   clean-between: %s\n' "$OUT_DIR" "$BUILD_ROOT" "$CLEAN_BETWEEN"

fail=0
for tok in "${TOKENS[@]}"; do
	case " ${ALL_TOKENS[*]} " in *" $tok "*) ;; *) echo "[build-engines] unknown token: $tok" >&2; fail=1; continue;; esac
	target_dir="$BUILD_ROOT/$tok"
	echo "=== [$tok] building $(date +%H:%M:%S) ==="
	if ! CARGO_TARGET_DIR="$target_dir" $CARGO build --release \
			--manifest-path "$ENGINE_CRATE/Cargo.toml" \
			--no-default-features --features "$tok"; then
		echo "[build-engines] [$tok] BUILD FAILED" >&2; fail=1
		[ "$CLEAN_BETWEEN" = "1" ] && rm -rf "$target_dir"
		continue
	fi
	cp "$target_dir/release/firmfuzz-engine" "$OUT_DIR/firmfuzz-engine-$tok"
	got="$("$OUT_DIR/firmfuzz-engine-$tok" --print-arch)"
	if [ "$got" != "$tok" ]; then
		echo "[build-engines] [$tok] --print-arch MISMATCH: got '$got'" >&2; fail=1
	else
		echo "[build-engines] [$tok] OK ($(du -h "$OUT_DIR/firmfuzz-engine-$tok" | cut -f1))"
	fi
	[ "$CLEAN_BETWEEN" = "1" ] && rm -rf "$target_dir"
done

echo "=== engines in $OUT_DIR ==="
ls -1 "$OUT_DIR"/firmfuzz-engine-* 2>/dev/null || true
exit $fail
