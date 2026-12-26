# Running FuzzMaxxer in Docker

A self-contained image of the full pipeline (Stage1 recon → Stage2 LibAFL-QEMU engine
→ Stage3 triage). **Engines are compiled during `docker build`** and baked in, so at
analysis time the container runs **fully offline** (challenge constraint C4).

## Build

All 8 guest ISAs (arm, armeb, mips, mipsel, i386, ppc, x86_64, aarch64).
~30–40 min of CPU, ~6 GB free disk needed *during* build (peak is bounded by
`CLEAN_BETWEEN=1`; the final image keeps only the ~17 MB binaries):

```bash
docker build -t fuzzmaxxer .
```

Build only the arch(es) you need (much faster and smaller):

```bash
# e.g. a MIPS little-endian device (D-Link) + ARM (Tenda)
docker build --build-arg ENGINE_ARCHS="mipsel arm" -t fuzzmaxxer .
```

## Run (offline)

Mount the firmware **read-only** and an output directory for results:

```bash
docker run --rm -it --network none \
  -v "$PWD/firmware:/work:ro" \
  -v "$PWD/results:/app/output" \
  fuzzmaxxer /work/DIR-860L_B1_FW203b03.bin --fuzz-budget 600 -j 4
```

- `--network none` proves the offline requirement; the pipeline never needs the network at run time.
- `-it` gives you the Rich TUI. Omit `-t` (e.g. in CI) and it auto-falls back to a headless line-streaming run.
- Results land in `./results/<firmware-name>/` on the host (manifest, findings, triage, logs).
- First positional arg = firmware path (inside the container); everything after is forwarded to `orchestrator.py` (`--fuzz-budget`, `-j`, `--targets`, `--engine-arch`, etc.).

Examples:

```bash
# fuzz a single daemon, headless, short budget
docker run --rm -v "$PWD/firmware:/work:ro" -v "$PWD/results:/app/output" \
  fuzzmaxxer /work/fw.bin --targets httpd --fuzz-budget 120 --no-pause-on-exit

# see all options
docker run --rm fuzzmaxxer --help
```

## Where's my output?

The TUI and logs print paths **inside the container**, e.g.
`/app/output/<firmware>/triage/report`. `/app` exists only inside the container, so
`cd /app` on the host fails. Your results are on the host under the directory you
mounted to `/app/output` (the `-v` target above) — just drop the `/app/output` prefix:

| On screen (container) | On your host |
|---|---|
| `/app/output/<firmware>/manifest.json` | `./results/<firmware>/manifest.json` |
| `/app/output/<firmware>/triage/findings` | `./results/<firmware>/triage/findings` |
| `/app/output/<firmware>/triage/report` | `./results/<firmware>/triage/report` |

Because the engine binaries live **inside the image** (not on the host), the per-finding
`repro.sh` and `check-output` must also run **inside the container** — `chmod`/`sudo` on
the host will not help. Mount your results back to `/app/output` and run them there:

```bash
# replay one finding
docker run --rm --network none --security-opt seccomp=unconfined \
  -v "$PWD/results:/app/output" --entrypoint sh fuzzmaxxer \
  /app/output/<firmware>/triage/findings/FF-001/repro.sh

# re-verify the whole output
docker run --rm -v "$PWD/results:/app/output" --entrypoint sh fuzzmaxxer -c \
  'cd /app && PYTHONPATH=Stage3-triage/src python3 -m triage.cli check-output /app/output/<firmware>/triage'
```

## Notes

- **Don't bind-mount over `/app`.** The baked engines are made newer than the
  in-image source so the freshness gate skips rebuilding them. Overlaying the
  source tree with host files (newer mtimes) would make the engines look "stale"
  and trigger a rebuild — which needs the network and the Rust toolchain.
- **Resource footprint (C3):** give the container enough CPU/RAM for parallel
  targets (`-j N`). Peak RSS is reported per target in the TUI / benchmark output.
- **Determinism:** the image pins `LC_ALL=C`, `TZ=UTC`, `PYTHONHASHSEED=0`; triage
  replays under a fixed QEMU `-cpu` with ASLR disabled, same as a bare-metal run.
- If an engine build fails, it's almost always a missing system build-dep for the
  QEMU fork — check the `scripts/build-engines.sh` output in the build log and the
  package list in the `Dockerfile`.
- **Recon extraction (`sasquatch`):** many router firmwares use a non-standard,
  Broadcom-variant SquashFS (swapped magic, modified LZMA) that vanilla
  `squashfs-tools`/`unsquashfs` cannot unpack. The image installs `sasquatch`
  (a patched `unsquashfs` fork, via a pinned `.deb` from
  [`onekey-sec/sasquatch`](https://github.com/onekey-sec/sasquatch/releases))
  specifically for this. If Stage 1 reports `0 target(s)` for a firmware image
  that should have a populated rootfs, check `work/uvf/extracted/` for an
  empty/un-extracted SquashFS chunk and confirm `sasquatch -version` runs
  inside the container.
