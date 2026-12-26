# FuzzMaxxer

> Offline firmware rehosting, fuzzing, and triage — from a raw firmware image to replay-validated, SARIF-ready findings.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-stable-000000?logo=rust&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)
![Engine](https://img.shields.io/badge/engine-LibAFL%20%2B%20QEMU-orange)
![Runs](https://img.shields.io/badge/runs-fully%20offline-success)
[![Notices](https://img.shields.io/badge/third--party-notices-lightgrey)](THIRD_PARTY_NOTICES.md)

FuzzMaxxer takes a closed-source firmware image or an extracted root filesystem and produces deterministic recon contracts, per-target fuzzing campaigns, replay-validated findings, reachability evidence, SARIF, and standalone reproducers — all fully offline.

## Demo



https://github.com/user-attachments/assets/3aa97131-37d9-4726-8bb5-960f15fe6fdb



## Features

- **Three-stage pipeline** — Recon → Engine → Triage, with frozen file contracts between stages.
- **Zero-execution recon** — unblob/binwalk extraction, ELF cataloging, Capstone seam analysis, NVRAM/port and protocol discovery, and a bounded attacker-reachability graph.
- **LibAFL-QEMU fuzzing** — per-target, persistent-boundary fuzzing across 8 guest architectures, with virtualized services, CoW snapshots, and allocator/shadow checks.
- **Evidence-gated triage** — deterministic cold-boot replay, minimization, causal grouping, CWE/CVSS evidence, SARIF, and standalone reproducers.
- **Deterministic and offline** — pinned locale, timezone, and hash seed; no `LD_PRELOAD`; runs under `--network none`.

## Table of contents

- [Quick start](#quick-start)
- [Sample firmware](#sample-firmware)
- [Building the engines](#building-the-engines)
- [Pipeline](#pipeline)
- [Output layout](#output-layout)
- [Command reference](#command-reference)
- [Validation and results](#validation-and-results)
- [Advanced usage](#advanced-usage)
- [Attacker reachability](#attacker-reachability)
- [Requirements](#requirements)
- [Determinism and safety](#determinism-and-safety)
- [Checking reproducibility](#checking-reproducibility)
- [Repository layout](#repository-layout)
- [Troubleshooting](#troubleshooting)

> The checkout directory may have any name — FuzzMaxxer resolves its own repository root from `run.sh`; no runtime path is hard-coded to a directory named `FuzzMaxxer`.

## Quick start

FuzzMaxxer runs either as a self-contained **Docker image** (recommended — no toolchain setup) or directly **from source**.

### Option A — Docker (recommended, no setup)

Only Docker is required. The image installs all build/recon dependencies and compiles the per-architecture engines during `docker build`, so analysis runs fully offline afterward.

```bash
# Clone the repository and enter it (the checkout directory may have any name).
git clone <REPO_URL> fuzzmaxxer
cd fuzzmaxxer

# BuildKit is required (Docker 23+ enables it by default).
export DOCKER_BUILDKIT=1

# Build the image (compiles + bakes in all 8 engines; ~30-40 min, ~6 GB disk).
docker build -t fuzzmaxxer .
# ...or build only the arch(es) you need, much faster:
#   docker build --build-arg ENGINE_ARCHS="arm mipsel" -t fuzzmaxxer .

# Run fully offline on a firmware image you provide (the repo ships no firmware).
mkdir -p firmware results
cp /path/to/your_firmware.bin firmware/
docker run --rm -it --network none --security-opt seccomp=unconfined \
  -v "$PWD/firmware:/work:ro" \
  -v "$PWD/results:/app/output" \
  fuzzmaxxer /work/your_firmware.bin --fuzz-budget 600 -j 4
```

> ⚠️ **`--security-opt seccomp=unconfined` is required.** Deterministic replay turns ASLR off with `setarch -R`, a syscall Docker's default seccomp profile blocks — without the flag the run silently continues with ASLR **on**. See [DOCKER.md](DOCKER.md).

Results land in `./results/<firmware-name>/`. Everything after the firmware path is forwarded to the pipeline (`--fuzz-budget`, `-j`, `--targets`, …); run `docker run --rm fuzzmaxxer --help` for the full list. `-it` gives the Rich TUI (omit `-t` for headless). Do **not** bind-mount over `/app` — it makes the baked engines look stale and forces a rebuild. Full details are in [DOCKER.md](DOCKER.md).

> ℹ️ Re-running the same firmware reuses `./results/<firmware-name>/`. If a previous run was interrupted, clear that folder first — see [Troubleshooting](#troubleshooting).

### Option B — From source

Run these commands from the repository root.

```bash
# Optional but recommended: isolate the Python dependencies.
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt

# Build all supported guest-architecture engines.
rustup toolchain install stable
./scripts/build-engines.sh

# Run FuzzMaxxer on a firmware image or extracted root filesystem.
./run.sh <firmware_image_or_rootfs_dir> --no-pause-on-exit
```

The default campaign fuzzes up to 10 automatically selected targets for 300 seconds per target. For a quick smoke test:

```bash
./run.sh <firmware_image_or_rootfs_dir> \
  --fuzz-budget 60 \
  --max-targets 2 \
  --no-pause-on-exit
```

The same entry point can be invoked directly with `python3 src/orchestrator.py --help`.

Recon, the engine, and triage execute locally once their dependencies and engine binaries are present. Installing Python packages or building a missing Cargo dependency may contact package registries; prepare those dependencies and caches in advance for a strictly air-gapped run.

## Sample firmware

The repository ships no firmware. For a ready-to-run example, use the Tenda AC15 image below as the `your_firmware.bin` in the Quick start.

| Image | Size | Download |
|---|---|---|
| `US_AC15V1.0BR_V15.03.05.18_multi_TD01.bin` | ~10.6 MB | [Google Drive](https://drive.google.com/file/d/1wW0pIzbyrOzxgQhDRBi355ZVRmQx459A/view?usp=sharing) |

<details>
<summary>SHA256 (reference image)</summary>

```text
8727e3470dd2280cd2bc0a75c5f9fccc93082df855a60c551d2e06cd234c7025
```

</details>

## Building the engines

FuzzMaxxer uses one LibAFL-QEMU engine binary per guest architecture. The supported architecture tokens are `arm`, `armeb`, `mips`, `mipsel`, `i386`, `ppc`, `x86_64`, and `aarch64`.

```bash
./scripts/build-engines.sh              # build every architecture
./scripts/build-engines.sh arm          # build one
./scripts/build-engines.sh arm mipsel   # build a subset
```

The build script defaults to Cargo build roots under `$HOME/tokbuild/`, engine binaries under `$HOME/firmfuzz-engines/`, `cargo +stable`, `LLVM_CONFIG_PATH=/usr/bin/llvm-config-18`, `CFLAGS=-Wno-error`, and `RUSTFLAGS=-C link-arg=-latomic`. These are build caches and install locations, not source paths, and can be relocated without renaming the checkout:

```bash
BUILD_ROOT=/tmp/fuzzmaxxer-build \
OUT_DIR=/tmp/fuzzmaxxer-engines \
./scripts/build-engines.sh arm
```

FuzzMaxxer also builds missing or stale engines automatically before Recon. Limit that automatic build to selected architectures with `--engine-arch`:

```bash
./run.sh <firmware_image_or_rootfs_dir> --engine-arch arm --no-pause-on-exit
```

<details>
<summary>Cargo and toolchain compatibility workaround</summary>

When the system Cargo/Rust version reports lockfile, compiler, linker, `-Werror`, or `atomic` errors, use the stable toolchain and the same compatibility flags used by the build script:

```bash
rustup toolchain install stable

CARGO='cargo +stable' \
CFLAGS='-Wno-error' \
RUSTFLAGS='-C link-arg=-latomic' \
LLVM_CONFIG_PATH=/usr/bin/llvm-config-18 \
./scripts/build-engines.sh arm
```

If the LLVM binary has a different name, point `LLVM_CONFIG_PATH` at the installed binary:

```bash
command -v llvm-config-18 || command -v llvm-config
```

For a direct one-architecture Cargo build, use:

```bash
CARGO_TARGET_DIR=/tmp/fuzzmaxxer-cargo-arm \
CFLAGS='-Wno-error' \
RUSTFLAGS='-C link-arg=-latomic' \
LLVM_CONFIG_PATH=/usr/bin/llvm-config-18 \
cargo +stable build --release \
  --manifest-path Stage2-engine/Cargo.toml \
  --no-default-features \
  --features arm
```

Then either place the resulting binary where the discovery logic searches, or pass it explicitly:

```bash
./run.sh <firmware_image_or_rootfs_dir> \
  --engine-bin /tmp/fuzzmaxxer-cargo-arm/release/firmfuzz-engine \
  --no-pause-on-exit
```

</details>

## Pipeline

`run.sh` is the stable entry point. `src/orchestrator.py` runs the three FuzzMaxxer stages and passes frozen file contracts between them.

```text
 firmware image (.bin / .img / rootfs directory)
        │
        ▼
┌─ RECON · Stage1_recon ────────────────────────────────────────────────┐
│  symlink-safe unblob/binwalk extraction, or raw SquashFS carving    │
│  zero-execution ELF cataloging with readelf/nm/strings              │
│  Capstone PLT/seam analysis, dependency graphing, NVRAM/ports,      │
│  protocol dictionaries, seeds, and bounded reachability graph       │
│  OUT: manifest.json · recon/dicts · recon/seeds · reachability.json │
└─────────────────────────────────────────────────────────────────────┘
        │
        ▼
┌─ ENGINE · Stage2-engine ───────────────────────────────────────────┐
│  per-target LibAFL-QEMU fuzzing at persistent input boundaries   │
│  virtualized sockets, IPC, NVRAM, CGI, and filesystem behavior   │
│  CoW snapshots, allocator/shadow checks, loop/OOM monitoring,    │
│  outbound information-leak checks, and bandit scheduling         │
│  OUT: campaign/engine/<id>/ and merged findings_raw/             │
└──────────────────────────────────────────────────────────────────┘
        │
        ▼
┌─ TRIAGE · Stage3-triage ───────────────────────────────────────────┐
│  deterministic cold-boot replay, minimization, causal grouping,  │
│  CWE/CVSS evidence, reachability assessment, SARIF, and repros   │
│  OUT: triage/findings/ · triage/report/                          │
└──────────────────────────────────────────────────────────────────┘
```

The handoff is file-based:

| Handoff | Producer | Contract | Consumer |
|---|---|---|---|
| Recon → Engine | Recon | `manifest.json`, `recon/seeds/`, `recon/dicts/` | Engine |
| Engine → Triage | Engine | `campaign/findings_raw/<id>/raw_finding.json` and referenced input/evidence | Triage |
| Recon → Triage | Recon | `reachability.json` supplied through `--recon` | Triage |

Before triage, FuzzMaxxer merges each selected target's raw findings, gives them globally unique IDs, and deduplicates by faulting-instruction signature when deduplication is enabled. Triage then performs replay, minimization, causal analysis, and bundle verification.

## Output layout

For an input whose basename is `<firmware>`, the main run directory is `output/<firmware>/`:

```text
output/<firmware>/
├── manifest.json                    # Recon target and seam contract
├── reachability.json                # Bounded attacker-reachability graph
├── nvram_defaults.json              # Recovered NVRAM defaults
├── _diag/
│   ├── stage1_summary.json          # Recon counts and resource summary
│   └── dep_graph.json               # Dependency and seam counts
├── recon/
│   ├── dicts/<target>.dict          # Per-target dictionaries
│   └── seeds/<target>/*.bin         # Recon-generated seed corpus
├── corpus/<target>/                 # Persistent corpus reuse, when enabled
├── campaign/
│   ├── engine/<target>/             # Queue, metrics, benchmark, raw findings
│   └── findings_raw/                # Merged and deduplicated raw findings
├── triage/
│   ├── findings/FF-NNN/             # Finding, evidence, report, and repro files
│   ├── report/                      # Summary, metrics, target metrics, SARIF
│   └── unreproduced_observations.json
├── pipeline_benchmark.json          # Best-effort stage/resource rollup
└── logs/                            # orchestrator, Recon, Engine, Triage logs
```

The orchestrator removes stale `campaign/` and `triage/` data before a rerun of the same firmware, while preserving Recon output and the reusable `corpus/` store. Use a new firmware basename or archive the old output if both runs must be retained.

## Command reference

All options below belong to `./run.sh`:

| Option | Default | Meaning |
|---|---:|---|
| `--fuzz-budget N` | `300` | Seconds of fuzzing per target. |
| `--max-targets N` | `10` | Maximum targets chosen by automatic selection. |
| `--targets ID[,ID...]` | unset | Explicit target IDs; overrides automatic selection. |
| `--engine-timeout-ms N` | `6000` | Per-execution Engine timeout in milliseconds. |
| `--triage-timeout-ms N` | `6000` | Per-replay Triage timeout in milliseconds. |
| `--dedup` / `--no-dedup` | `--dedup` | Deduplicate raw findings by faulting-instruction signature before Triage. |
| `--max-findings-per-target N` | `0` | Cap representatives per target; `0` means unlimited. |
| `--corpus-recycle` / `--no-corpus-recycle` | enabled | Reuse per-target fuzzing and minimized-crash seeds under `output/<firmware>/corpus/`. |
| `--strict` | off | Run `check-output --strict` after Triage. |
| `--engine-bin PATH` | auto | Use one explicit prebuilt Engine binary. |
| `--engine-arch TOKEN[,TOKEN...]` | all missing/stale | Limit automatic engine builds to selected architecture tokens. Ignored with `--engine-bin`. |
| `--jobs N` | 75% of CPUs | Maximum concurrent Engine targets. |
| `--triage-jobs N` | 75% of CPUs, capped at 2 | Maximum concurrent Triage findings. |
| `--stall-timeout-secs N` | `0` | Stop a target after N seconds without new edges/findings; `0` disables this. |
| `--pause-on-exit` / `--no-pause-on-exit` | on | Keep the TUI open after completion, or exit automatically. |

Automatic selection considers targets with `harness_mode != null` and recon seeds, orders them by seed count, filters out architectures without an available Engine, and applies `--max-targets`. With no seeded targets, it falls back to the first available fuzzable targets.

## Validation and results

A validated run on the included Tenda AC15 image catalogs:

- **133** ELF target records;
- **85** fuzzable ARM targets — **60** network/IPC daemon targets and **25** library-trampoline targets;
- **25** non-runtime Mode-B shared libraries selected through active-target dependencies;
- **243** individual candidate function seams across those selected libraries.

The pipeline log's shared-library count is 25 libraries, while the manifest stores 243 candidate seam entries. Recon also generates seeds and dictionaries, the orchestrator fuzzes the selected seeded targets, and Triage publishes only the evidence that survives its replay and contract checks. Non-reproducing observations remain separate from published findings.

<details>
<summary>Target-specific campaign metrics (nine-target socket campaign)</summary>

The supplied `manifest.tsv`, `comparison.csv`, and `comparison.md` describe a nine-target socket campaign against the Tenda AC15 target set. Each target ran for **7,200 seconds**, with a parallel wall-clock time of **7,210 seconds** versus a sequential-equivalent time of approximately **64,800 seconds**, for an **8.99× speedup**.

Across the nine targets, the campaign completed **9,185,208 executions**; the per-target `edges_found` values sum to **11,678**. Per-target bitmap coverage ranged from **0.45% to 5.31%**, stability ranged from **93.14% to 100.00%**, and peak RSS ranged from **41.7 MB to 42.1 MB**.

The supplied comparison records **0 saved raw crashes** and **0 unique minimized findings** for every target. It does record first-hang and first-finding timings for `bin/httpd` at 1,407 seconds and `bin/miniupnpd` at 3,505 seconds; no first-crash timing is present. Those timing signals are not published vulnerability findings; without raw crash artifacts and replay-validated `triage/findings/FF-NNN/` bundles, no vulnerability claim is made here.

**Run-summary manifest.** `manifest.tsv` maps each target to the source summary record used by the comparison:

| Target | Source summary |
|---|---|
| `bin/httpd` | `work_bin_httpd_/summary.json` |
| `bin/dhttpd` | `work_bin_dhttpd_/summary.json` |
| `usr/sbin/dnsmasq` | `work_usr_sbin_dnsmasq_/summary.json` |
| `bin/miniupnpd` | `work_bin_miniupnpd_/summary.json` |
| `bin/minidlna` | `work_bin_minidlna_/summary.json` |
| `bin/dhcpcd` | `work_bin_dhcpcd_/summary.json` |
| `bin/dhcps` | `work_bin_dhcps_/summary.json` |
| `usr/sbin/udhcpc` | `work_usr_sbin_udhcpc_/summary.json` |
| `usr/sbin/udhcpd` | `work_usr_sbin_udhcpd_/summary.json` |

When target-specific `finding.json`, `reproduction.json`, and replay evidence become available, they can be added below the corresponding target without changing these campaign metrics.

</details>

## Advanced usage

<details>
<summary>Run a specific target and inspect its results</summary>

Target IDs come from `manifest.json`. A target can be selected explicitly, which is useful for a focused run:

```bash
./run.sh <firmware_image_or_rootfs_dir> \
  --targets <target_id> \
  --fuzz-budget 300 \
  --no-pause-on-exit
```

Run several targets explicitly:

```bash
./run.sh <firmware_image_or_rootfs_dir> \
  --targets <target_id_1>,<target_id_2> \
  --fuzz-budget 300 \
  --no-pause-on-exit
```

After a run, inspect the target's Engine artifacts and the published findings:

```bash
export FW=<firmware_basename>
export TARGET=<target_id>

find "output/$FW/campaign/engine/$TARGET" -maxdepth 2 -type f -print | sort
find "output/$FW/triage/findings" -maxdepth 2 -type f -print | sort

# No jq is required.
python3 - <<'PY'
import json
import os
from pathlib import Path

fw = os.environ["FW"]
target = os.environ["TARGET"]
root = Path("output") / fw

manifest = json.loads((root / "manifest.json").read_text())
entry = next((item for item in manifest["targets"] if item["id"] == target), None)
print("manifest target:")
print(json.dumps(entry, indent=2) if entry else f"not found: {target}")

metrics = root / "triage" / "report" / "target_metrics.json"
if metrics.is_file():
    report = json.loads(metrics.read_text())
    print("target metrics:")
    for row in report.get("targets", []):
        if row.get("target_id") == target:
            print(json.dumps(row, indent=2))
PY

PYTHONPATH=Stage3-triage/src \
  python3 -m triage.cli check-output "output/$FW/triage"
```

For a strict release-gate check, use:

```bash
PYTHONPATH=Stage3-triage/src \
  python3 -m triage.cli check-output "output/$FW/triage" --strict
```

The strict check requires the replay and publication evidence enforced by the triage release gate, including stable replay and required repro artifacts.

</details>

<details>
<summary>Recon, Engine, and Triage standalone commands</summary>

Use these when debugging one handoff instead of running the full product:

```bash
# Recon only. Writes output/<input-basename>/.
python3 -m Stage1_recon.main <firmware_image_or_rootfs_dir>

# Remove Recon output for one input basename. Review the path before using it.
python3 -m Stage1_recon.main <firmware_image_or_rootfs_dir> --clean

# Show Recon CLI options.
python3 -m Stage1_recon.main --help

# Show Triage CLI options.
PYTHONPATH=Stage3-triage/src python3 -m triage.cli --help
```

The Engine binary supports `fuzz`, `single-shot`, `trace-out`, and `batch-replay` modes. The orchestrator normally supplies the required paths and options. A direct single-shot example is:

```bash
ENGINE=/path/to/firmfuzz-engine-arm
MANIFEST=output/<firmware>/manifest.json

"$ENGINE" \
  --mode single-shot \
  --manifest "$MANIFEST" \
  --target-id <target_id> \
  --input /path/to/input.bin \
  --timeout-ms 6000
```

Check an Engine's compiled architecture and run it directly for one target:

```bash
"$ENGINE" --print-arch

mkdir -p /tmp/fuzzmaxxer-engine-run /tmp/fuzzmaxxer-engine-corpus
"$ENGINE" \
  --mode fuzz \
  --manifest "$MANIFEST" \
  --target-id <target_id> \
  --out-dir /tmp/fuzzmaxxer-engine-run \
  --corpus-dir /tmp/fuzzmaxxer-engine-corpus \
  --metrics /tmp/fuzzmaxxer-engine-run/metrics.ndjson \
  --budget 60 \
  --timeout-ms 6000
```

To run Triage directly on an Engine campaign, provide the Recon output and an Engine matching the target architecture:

```bash
PYTHONPATH=Stage3-triage/src \
  python3 -m triage.cli team \
  "output/<firmware>/campaign" \
  "output/<firmware>/triage" \
  --recon "output/<firmware>" \
  --engine-bin /path/to/firmfuzz-engine-arm \
  --timeout-ms 6000 \
  --jobs 1

PYTHONPATH=Stage3-triage/src \
  python3 -m triage.cli check-output "output/<firmware>/triage"
```

</details>

## Attacker reachability

Recon emits a bounded function-level call graph in `reachability.json`:

- function nodes use `bin:<path>!<function>` and `lib:<path>!<symbol>` IDs and carry image-base-relative RVAs;
- `intra_call` edges represent direct intra-module calls;
- `elf_dt_needed_call` edges represent direct PLT calls into tracked shared-library exports;
- roots are network-ingress handlers such as `recv` and `accept`, with forward pruning to an attacker-reachable subgraph.

Triage maps a finding's faulting PC to its enclosing function when possible and records `crash_function` plus `attacker_path_to_crash`. Indirect dispatch, unresolved function pointers, and faults inside libc are not presented as proven static chains; those cases remain explicitly unresolved.

## Requirements

> Using the Docker image (Quick start, Option A)? You can skip this section — the image provides all of the following and builds the engines for you.

- Python 3.11 or newer;
- the pinned Python packages in `requirements.txt`: Capstone, `jsonschema`, `rich`, and `unblob`;
- GNU binutils tools `readelf`, `nm`, and `strings`;
- Rust/Cargo with the stable toolchain for Engine builds;
- an LLVM `llvm-config` binary and a working C compiler/linker for Engine builds;
- `binwalk` as an optional extraction fallback when the input is a firmware image and `unblob` is unavailable;
- a prebuilt Engine per selected architecture, or enough Rust/Cargo tooling to build one automatically.

The Triage implementation is run from `Stage3-triage/src` by the orchestrator and does not require a separate top-level installation. The standalone Triage contract and schema documentation are in [Stage3-triage/docs](Stage3-triage/docs/).

## Determinism and safety

`run.sh` and `src/orchestrator.py` pin `LC_ALL=C`, `TZ=UTC`, `PYTHONHASHSEED=0`, `PYTHONDONTWRITEBYTECODE=1`, and `SOURCE_DATE_EPOCH`. Recon catalogs ELF files without executing them. Extraction uses safe path handling for firmware symlinks. Fuzzing uses QEMU user mode, virtualized guest services, persistent-boundary snapshots, and no `LD_PRELOAD`.

Triage attempts three clean replays with ASLR disabled and a pinned QEMU CPU. Findings that do not meet the available evidence and reproduction requirements are reported as inconclusive or unreproduced rather than promoted to confirmed defects.

## Checking reproducibility

Reproducibility here means a **published finding replays to the same fault every time** — not that a whole fuzzing campaign is byte-identical (fuzzing is stochastic, so execution counts and coverage vary between runs). Every finding under `triage/findings/FF-NNN/` ships what you need to re-verify it: the minimized `crash_input.bin`, a `reproduction.json` record of the replays, and a `repro.sh` replay script.

### Automated check (`check-output`)

`check-output` validates the whole published output — schemas, references, retained hashes, and replay/report counts. It runs automatically at the end of a Docker run (look for `check-output: exit code 0` in the Output Artifacts panel), so you rarely need to run it by hand.

To re-run it on Docker-produced output, run it **inside the container** (the engine and Python dependencies live there):

```bash
docker run --rm -v "$PWD/results:/app/output" \
  --entrypoint sh fuzzmaxxer -c \
  'cd /app && PYTHONPATH=Stage3-triage/src python3 -m triage.cli check-output /app/output/<firmware>/triage'
```

Exit code `0` means it passed. Add `--strict` for the release gate, which additionally requires stable replay (3/3) and the repro artifacts; you can also append `--strict` to `./run.sh …` to run this check automatically after Triage.

<details>
<summary>Running check-output on a source-mode run</summary>

For a run done from source (engines installed on the host), run it from the repo root against the local `output/` directory:

```bash
PYTHONPATH=Stage3-triage/src \
  python3 -m triage.cli check-output "output/<firmware>/triage"
```

This needs the Python dependencies (`jsonschema`, `rich`) installed. It does **not** work on Docker-produced output, whose findings reference the container's engine paths (`/root/firmfuzz-engines/...`).

</details>

### Replaying one finding (`repro.sh`)

> ⚠️ **Run `repro.sh` inside the Docker container, not on the host.** The engine binary it invokes (`/root/firmfuzz-engines/firmfuzz-engine-<arch>`) is baked into the image, not installed on your machine — so running the script directly on the host fails with *"No such file or directory"* / *"Permission denied"*. `chmod +x` and `sudo` do **not** help; they are not needed.

Mount your results into the container and run the finding's script (example: `FF-002`):

```bash
docker run --rm --network none --security-opt seccomp=unconfined \
  -v "$PWD/results:/app/output" \
  --entrypoint sh fuzzmaxxer \
  /app/output/<firmware>/triage/findings/FF-002/repro.sh
```

A reproducible finding prints a JSON line ending in `"triggered": true`, with the same oracle and fault address recorded in the finding, and exits `0`:

```json
{"triggered": true, "oracle": "heap_invalid_free", "execution_outcome": "crashed",
 "fault_module": "/lib/libc.so.0", "fault_addr": "0xa3890",
 "detail": "free() on untracked pointer 0xa3890"}
```

Change `FF-002` to any finding ID. By default the script replays that finding's bundled `crash_input.bin`; pass a different input as an argument to test it instead.

<details>
<summary>Replaying outside the container</summary>

Extract the matching engine from the image once, then point the script at it with environment variables (use the `firmfuzz-engine-<arch>` whose architecture matches the target):

```bash
docker create --name tmp fuzzmaxxer
docker cp tmp:/root/firmfuzz-engines/firmfuzz-engine-arm ./firmfuzz-engine-arm
docker rm tmp

FIRMFUZZ_ENGINE_BIN="$PWD/firmfuzz-engine-arm" \
FIRMFUZZ_MANIFEST="$PWD/results/<firmware>/manifest.json" \
FIRMFUZZ_WORKDIR="$PWD/results/<firmware>" \
./results/<firmware>/triage/findings/FF-002/repro.sh
```

The script disables ASLR itself via `setarch -R`.

</details>

### Determinism of recon

Recon executes no guest code and pins its environment, so running it twice on the same firmware produces identical contracts:

```bash
python3 -m Stage1_recon.main <firmware>; mv output/<firmware> /tmp/run_a
python3 -m Stage1_recon.main <firmware>; mv output/<firmware> /tmp/run_b
diff <(jq -S . /tmp/run_a/manifest.json) <(jq -S . /tmp/run_b/manifest.json) && echo "recon reproducible"
```

## Repository layout

```text
<checkout-root>/
├── README.md                    # FuzzMaxxer usage and contracts
├── run.sh                       # deterministic entry point (standalone)
├── src/                         # orchestration (CLI/TUI)
│   ├── orchestrator.py          # Recon → Engine → Triage orchestration
│   └── tui.py                   # Rich TUI cockpit and run summary
├── requirements.txt             # pinned Recon/runtime Python packages
├── Stage1_recon/                # extraction, cataloging, graphing, seeds
├── Stage2-engine/               # LibAFL-QEMU Engine crate and contracts
├── Stage3-triage/               # Triage CLI, schemas, and documentation
├── scripts/build-engines.sh     # multi-architecture Engine build
├── LICENSE.md                   # third-party license disclosure
└── output/                      # generated run artifacts, per input basename
```

The component directories communicate through the documented JSON/file contracts. The product name is FuzzMaxxer; directory names such as `Stage2-engine` and `Stage3-triage` are implementation paths, not alternate product names.

## Troubleshooting

**Stale output after an interrupted run.** Output lives in the host-mounted `./results/<firmware-name>/`. A cancelled run (Ctrl-C, OOM, crash) leaves that folder behind, and the next run reuses it instead of starting fresh. Delete it first (it is root-owned, so `sudo` is required):

```bash
sudo rm -rf results/<firmware-name>     # clear one firmware
sudo rm -rf results && mkdir results    # or wipe everything
```

**Replays recorded as `aslr: null`.** The run is missing `--security-opt seccomp=unconfined`, so `setarch -R` could not disable ASLR. Re-run with the flag (see [Quick start](#quick-start)).

**Engines look stale / rebuild every run (Docker).** A bind-mount over `/app` shadows the baked engines. Mount firmware and results elsewhere (`/work`, `/app/output`), never over `/app`.
