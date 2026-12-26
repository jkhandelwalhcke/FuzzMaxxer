# Third-party open-source license disclosure

The problem statement asks teams to respect and disclose the licenses of the open-source components they use. This file documents the components identified in this repository and its declared dependency graph. It does not grant a license for original project code.

The [complete package inventory](THIRD_PARTY_NOTICES.md) names every external crate in `Stage2-engine/Cargo.lock` and every package in a clean Python 3.11 Linux x86_64 resolution of `requirements.txt` on 2026-12-06. The [machine-readable inventory](ThirdPartyInventory.json) includes package versions and available artifact checksums. [`ThirdPartyLicenses/`](ThirdPartyLicenses/) preserves license and notice files from the corresponding downloaded wheels and cached crates where their archives supply them, along with the QEMU license files described below. Those upstream texts and file-level notices control over this summary.

## Third-party source included in this repository

| Component | Location | License information |
| --- | --- | --- |
| CVSS v4 calculator | `Stage3-triage/src/triage/vendor/cvss/cvss4.py` | The file carries its own FIRST/Red Hat BSD-style two-condition copyright and redistribution notice. |
| CVSS constants translated from the Red Hat/FIRST calculator | `Stage3-triage/src/triage/vendor/cvss/constants4.py` | [Upstream BSD-style notice](ThirdPartyLicenses/vendor_cvss/LICENSE.upstream), retained separately because the notice in `cvss4.py` says it applies only to that file. |
| CVSS exception classes | `Stage3-triage/src/triage/vendor/cvss/exceptions.py` | The file declares LGPL-3.0-or-later. Its [vendored LGPL text](Stage3-triage/src/triage/vendor/cvss/LICENSE) remains in place; the incorporated [GPL-3.0 text](ThirdPartyLicenses/GPL-3.0.txt) is supplied as well. |

The vendored file headers and `Stage3-triage/datasets/vendor.sha256` must remain with these files.

## Main dependency families

| Component | How it is used | License information |
| --- | --- | --- |
| LibAFL crates (`libafl`, `libafl_bolts`, `libafl_qemu`) | Rust fuzzing engine | MIT OR Apache-2.0, as declared by the locked 0.15.4 crates; package license texts are in [`ThirdPartyLicenses/rust/`](ThirdPartyLicenses/rust/). |
| QEMU user-mode source | Fetched by the LibAFL QEMU build; default bridge revision `a2180efeb068534ce2d4424b4bd97295b3d1c54a` | QEMU as a whole declares GPL-2.0, with file-level exceptions. The bridge's [`LICENSE`, `COPYING`, and `COPYING.LIB`](ThirdPartyLicenses/qemu/) are preserved. |
| Capstone | Python disassembly and native library used by Rust bindings | The Python wheel and native library use a BSD-style license; the Rust `capstone` crate declares MIT. Exact notices are in the package inventory. |
| unblob | Firmware extraction | MIT for unblob itself; its wheel also contains a [`NOTICE`](ThirdPartyLicenses/python/unblob-26.11.26/) for included third-party material. |
| LIEF | Installed transitively by unblob | Apache-2.0; its wheel lacks a license file, so the [versioned upstream license](ThirdPartyLicenses/python/lief-1.0.0/LICENSE.upstream) is supplied. |
| ubi-reader | Installed transitively by unblob | The package's files declare GPL-3.0-or-later; some adapted files also retain GPL-2.0-only or GPL-2.0-or-later notices. The [wheel license](ThirdPartyLicenses/python/ubi-reader-0.8.16/) and [GPL-2.0 text](ThirdPartyLicenses/GPL-2.0.txt) are included. |

The full inventory also records other Python packages, Rust crates, their declared license expressions, and local notice files. Rizin is not used by this repository; LIEF is present through unblob.

## Separate host tools

These tools may be called by the pipeline but are not stored in this repository. If a submission bundle includes their binaries, include that distribution's applicable notices and license texts.

| Tool | Role | License information |
| --- | --- | --- |
| GNU Binutils (`readelf`, `strings`) | ELF inspection | The installed tools checked here report GPL-3.0-or-later. |
| Binwalk | Optional firmware extraction fallback | MIT; see the [project license](https://github.com/ReFirmLabs/binwalk). |
| Squashfs-tools (`unsquashfs`) | Optional filesystem extraction | GPL-2.0; see the [project license](https://github.com/plougher/squashfs-tools). |

## Scope of this snapshot

No wheel files, host-tool binaries, or built engine binaries are present in the current repository. The Rust inventory covers all 289 external packages in the committed lockfile, including crates for platforms other than Linux. The Python inventory covers all 45 packages selected for the stated Python 3.11 environment; `requirements.txt` pins only the four direct packages, so future resolutions may select different transitive versions. The observed Python 3.14 difference is recorded in the inventory. Before distributing a different wheelhouse or prebuilt engine, match its actual package versions and license notices to this inventory and include any additional notices from that bundle.
