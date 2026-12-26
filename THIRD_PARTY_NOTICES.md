# Third-party dependency and license inventory

This inventory covers every package in `Stage2-engine/Cargo.lock` except the original `firmfuzz-engine` package, and every package in a clean Python 3.11 Linux x86_64 resolution of `requirements.txt` on 2026-12-06. License strings are those declared by package metadata unless a wheel contains more specific file-level notices. The accompanying `ThirdPartyLicenses/` directory preserves license and notice files from the corresponding package archives where supplied. This is a dependency disclosure, not a license for original project code.

Counts: 289 external Rust crates and 45 Python packages. Rust rows include packages for platforms other than Linux because they are present in `Cargo.lock`.

The four direct Python requirements are pinned. Their transitive requirements are not pinned in `requirements.txt`, so a future install can select different versions. The package set below is an exact dated resolution, not a universal claim for every Python environment.

## Python packages

| Package | Version | Relationship | Declared license and file-level notices | Local notices |
| --- | --- | --- | --- | --- |
| [annotated-types](https://pypi.org/project/annotated-types/0.8.0/) | 0.8.0 | transitive | MIT | [Files](ThirdPartyLicenses/python/annotated-types-0.8.0/) |
| [appdirs](https://pypi.org/project/appdirs/1.4.4/) | 1.4.4 | transitive | MIT | [Files](ThirdPartyLicenses/python/appdirs-1.4.4/) |
| [arpy](https://pypi.org/project/arpy/2.4.0/) | 2.4.0 | transitive | BSD-2-Clause | [Files](ThirdPartyLicenses/python/arpy-2.4.0/) |
| [attrs](https://pypi.org/project/attrs/26.1.0/) | 26.1.0 | transitive | MIT | [Files](ThirdPartyLicenses/python/attrs-26.1.0/) |
| [capstone](https://pypi.org/project/capstone/5.0.9/) | 5.0.9 | direct | BSD-3-Clause | [Files](ThirdPartyLicenses/python/capstone-5.0.9/) |
| [cffi](https://pypi.org/project/cffi/2.1.1/) | 2.1.1 | transitive | MIT-0 | [Files](ThirdPartyLicenses/python/cffi-2.1.1/) |
| [click](https://pypi.org/project/click/8.5.1/) | 8.5.1 | transitive | BSD-3-Clause | [Files](ThirdPartyLicenses/python/click-8.5.1/) |
| [cryptography](https://pypi.org/project/cryptography/50.0.2/) | 50.0.2 | transitive | Apache-2.0 OR BSD-3-Clause | [Files](ThirdPartyLicenses/python/cryptography-50.0.2/) |
| [dissect-cstruct](https://pypi.org/project/dissect-cstruct/4.7/) | 4.7 | transitive | Apache-2.0 | Package metadata only |
| [fs](https://pypi.org/project/fs/2.4.16/) | 2.4.16 | transitive | MIT | [Files](ThirdPartyLicenses/python/fs-2.4.16/) |
| [jefferson](https://pypi.org/project/jefferson/0.4.8/) | 0.4.8 | transitive | MIT | [Files](ThirdPartyLicenses/python/jefferson-0.4.8/) |
| [jsonschema](https://pypi.org/project/jsonschema/4.26.0/) | 4.26.0 | direct | MIT | [Files](ThirdPartyLicenses/python/jsonschema-4.26.0/) |
| [jsonschema-specifications](https://pypi.org/project/jsonschema-specifications/2025.9.1/) | 2025.9.1 | transitive | MIT | [Files](ThirdPartyLicenses/python/jsonschema-specifications-2025.9.1/) |
| [lark](https://pypi.org/project/lark/1.3.1/) | 1.3.1 | transitive | MIT | [Files](ThirdPartyLicenses/python/lark-1.3.1/) |
| [lief](https://pypi.org/project/lief/1.0.0/) | 1.0.0 | transitive | Apache-2.0 | [Files](ThirdPartyLicenses/python/lief-1.0.0/) |
| [lz4](https://pypi.org/project/lz4/4.4.5/) | 4.4.5 | transitive | BSD-3-Clause (bindings); BSD-2-Clause (bundled liblz4) | [Files](ThirdPartyLicenses/python/lz4-4.4.5/) |
| [lzallright](https://pypi.org/project/lzallright/0.2.6/) | 0.2.6 | transitive | MIT | [Files](ThirdPartyLicenses/python/lzallright-0.2.6/) |
| [lzfse](https://pypi.org/project/lzfse/0.4.2.post1/) | 0.4.2.post1 | transitive | MIT (bindings); BSD-3-Clause (bundled Apple lzfse) | [Files](ThirdPartyLicenses/python/lzfse-0.4.2.post1/) |
| [markdown](https://pypi.org/project/markdown/3.11.4/) | 3.11.4 | transitive | BSD-3-Clause | [Files](ThirdPartyLicenses/python/markdown-3.11.4/) |
| [markdown-it-py](https://pypi.org/project/markdown-it-py/4.3.0/) | 4.3.0 | transitive | MIT (two copyright notices) | [Files](ThirdPartyLicenses/python/markdown-it-py-4.3.0/) |
| [mdurl](https://pypi.org/project/mdurl/0.1.2/) | 0.1.2 | transitive | MIT | [Files](ThirdPartyLicenses/python/mdurl-0.1.2/) |
| [plotext](https://pypi.org/project/plotext/5.3.2/) | 5.3.2 | transitive | MIT | [Files](ThirdPartyLicenses/python/plotext-5.3.2/) |
| [pluggy](https://pypi.org/project/pluggy/1.7.0/) | 1.7.0 | transitive | MIT | [Files](ThirdPartyLicenses/python/pluggy-1.7.0/) |
| [pycparser](https://pypi.org/project/pycparser/3.12/) | 3.12 | transitive | BSD-3-Clause | [Files](ThirdPartyLicenses/python/pycparser-3.12/) |
| [pydantic](https://pypi.org/project/pydantic/2.14.4/) | 2.14.4 | transitive | MIT | [Files](ThirdPartyLicenses/python/pydantic-2.14.4/) |
| [pydantic-core](https://pypi.org/project/pydantic-core/2.50.5/) | 2.50.5 | transitive | MIT | [Files](ThirdPartyLicenses/python/pydantic-core-2.50.5/) |
| [pyfatfs](https://pypi.org/project/pyfatfs/1.1.0/) | 1.1.0 | transitive | MIT | [Files](ThirdPartyLicenses/python/pyfatfs-1.1.0/) |
| [pygments](https://pypi.org/project/pygments/2.21.0/) | 2.21.0 | transitive | BSD-2-Clause | [Files](ThirdPartyLicenses/python/pygments-2.21.0/) |
| [pymdown-extensions](https://pypi.org/project/pymdown-extensions/12.3/) | 12.3 | transitive | MIT | [Files](ThirdPartyLicenses/python/pymdown-extensions-12.3/) |
| [pyperscan](https://pypi.org/project/pyperscan/0.4.0/) | 0.4.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/python/pyperscan-0.4.0/) |
| [python-magic](https://pypi.org/project/python-magic/0.4.27/) | 0.4.27 | transitive | MIT | [Files](ThirdPartyLicenses/python/python-magic-0.4.27/) |
| [pyyaml](https://pypi.org/project/pyyaml/6.0.4/) | 6.0.4 | transitive | MIT | [Files](ThirdPartyLicenses/python/pyyaml-6.0.4/) |
| [rarfile](https://pypi.org/project/rarfile/4.5/) | 4.5 | transitive | ISC | [Files](ThirdPartyLicenses/python/rarfile-4.5/) |
| [referencing](https://pypi.org/project/referencing/0.37.0/) | 0.37.0 | transitive | MIT | [Files](ThirdPartyLicenses/python/referencing-0.37.0/) |
| [rich](https://pypi.org/project/rich/15.0.0/) | 15.0.0 | direct | MIT | [Files](ThirdPartyLicenses/python/rich-15.0.0/) |
| [rpds-py](https://pypi.org/project/rpds-py/2026.9.1/) | 2026.9.1 | transitive | MIT | [Files](ThirdPartyLicenses/python/rpds-py-2026.9.1/) |
| [setuptools](https://pypi.org/project/setuptools/84.2.1/) | 84.2.1 | transitive | MIT | [Files](ThirdPartyLicenses/python/setuptools-84.2.1/) |
| [six](https://pypi.org/project/six/1.17.0/) | 1.17.0 | transitive | MIT | [Files](ThirdPartyLicenses/python/six-1.17.0/) |
| [structlog](https://pypi.org/project/structlog/26.1.0/) | 26.1.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/python/structlog-26.1.0/) |
| [treelib](https://pypi.org/project/treelib/1.8.0/) | 1.8.0 | transitive | Apache-2.0 | [Files](ThirdPartyLicenses/python/treelib-1.8.0/) |
| [typing-extensions](https://pypi.org/project/typing-extensions/4.16.0/) | 4.16.0 | transitive | PSF-2.0 | [Files](ThirdPartyLicenses/python/typing-extensions-4.16.0/) |
| [typing-inspection](https://pypi.org/project/typing-inspection/0.4.5/) | 0.4.5 | transitive | MIT | [Files](ThirdPartyLicenses/python/typing-inspection-0.4.5/) |
| [ubi-reader](https://pypi.org/project/ubi-reader/0.8.16/) | 0.8.16 | transitive | GPL-3.0-or-later (package); GPL-2.0-only and GPL-2.0-or-later notices in adapted files | [Files](ThirdPartyLicenses/python/ubi-reader-0.8.16/) |
| [unblob](https://pypi.org/project/unblob/26.11.26/) | 26.11.26 | direct | MIT | [Files](ThirdPartyLicenses/python/unblob-26.11.26/) |
| [zstandard](https://pypi.org/project/zstandard/0.25.0/) | 0.25.0 | transitive | BSD-3-Clause | [Files](ThirdPartyLicenses/python/zstandard-0.25.0/) |

## Rust crates

| Crate | Version | Relationship | Declared license | Local notices |
| --- | --- | --- | --- | --- |
| [addr2line](https://crates.io/crates/addr2line/0.25.1) | 0.25.1 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/addr2line-0.25.1/) |
| [addr2line](https://crates.io/crates/addr2line/0.27.1) | 0.27.1 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/addr2line-0.27.1/) |
| [adler2](https://crates.io/crates/adler2/2.0.1) | 2.0.1 | transitive | 0BSD OR MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/adler2-2.0.1/) |
| [ahash](https://crates.io/crates/ahash/0.8.15) | 0.8.15 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/ahash-0.8.15/) |
| [aho-corasick](https://crates.io/crates/aho-corasick/1.1.5) | 1.1.5 | transitive | Unlicense OR MIT | [Files](ThirdPartyLicenses/rust/aho-corasick-1.1.5/) |
| [allocator-api2](https://crates.io/crates/allocator-api2/0.2.22) | 0.2.22 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/allocator-api2-0.2.22/) |
| [android_system_properties](https://crates.io/crates/android_system_properties/0.1.6) | 0.1.6 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/android_system_properties-0.1.6/) |
| [ansi_term](https://crates.io/crates/ansi_term/0.12.1) | 0.12.1 | transitive | MIT | Crate metadata only |
| [anstream](https://crates.io/crates/anstream/1.0.0) | 1.0.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/anstream-1.0.0/) |
| [anstyle](https://crates.io/crates/anstyle/1.0.14) | 1.0.14 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/anstyle-1.0.14/) |
| [anstyle-parse](https://crates.io/crates/anstyle-parse/1.0.0) | 1.0.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/anstyle-parse-1.0.0/) |
| [anstyle-query](https://crates.io/crates/anstyle-query/1.1.5) | 1.1.5 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/anstyle-query-1.1.5/) |
| [anstyle-wincon](https://crates.io/crates/anstyle-wincon/3.0.11) | 3.0.11 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/anstyle-wincon-3.0.11/) |
| [arbitrary-int](https://crates.io/crates/arbitrary-int/1.3.0) | 1.3.0 | transitive | MIT | [Files](ThirdPartyLicenses/rust/arbitrary-int-1.3.0/) |
| [arbitrary-int](https://crates.io/crates/arbitrary-int/2.2.0) | 2.2.0 | transitive | MIT | [Files](ThirdPartyLicenses/rust/arbitrary-int-2.2.0/) |
| [arrayvec](https://crates.io/crates/arrayvec/0.7.9) | 0.7.9 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/arrayvec-0.7.9/) |
| [autocfg](https://crates.io/crates/autocfg/1.5.1) | 1.5.1 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/autocfg-1.5.1/) |
| [backtrace](https://crates.io/crates/backtrace/0.3.77) | 0.3.77 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/backtrace-0.3.77/) |
| [bincode](https://crates.io/crates/bincode/2.0.1) | 2.0.1 | transitive | MIT | [Files](ThirdPartyLicenses/rust/bincode-2.0.1/) |
| [bincode_derive](https://crates.io/crates/bincode_derive/2.0.1) | 2.0.1 | transitive | MIT | [Files](ThirdPartyLicenses/rust/bincode_derive-2.0.1/) |
| [bindgen](https://crates.io/crates/bindgen/0.72.1) | 0.72.1 | transitive | BSD-3-Clause | [Files](ThirdPartyLicenses/rust/bindgen-0.72.1/) |
| [bitbybit](https://crates.io/crates/bitbybit/1.4.0) | 1.4.0 | transitive | MIT | [Files](ThirdPartyLicenses/rust/bitbybit-1.4.0/) |
| [bitflags](https://crates.io/crates/bitflags/2.13.2) | 2.13.2 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/bitflags-2.13.2/) |
| [blake3](https://crates.io/crates/blake3/1.8.8) | 1.8.8 | transitive | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | [Files](ThirdPartyLicenses/rust/blake3-1.8.8/) |
| [block-buffer](https://crates.io/crates/block-buffer/0.10.4) | 0.10.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/block-buffer-0.10.4/) |
| [block2](https://crates.io/crates/block2/0.6.2) | 0.6.2 | transitive | MIT | Crate metadata only |
| [bstr](https://crates.io/crates/bstr/1.14.0) | 1.14.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/bstr-1.14.0/) |
| [bumpalo](https://crates.io/crates/bumpalo/3.20.4) | 3.20.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/bumpalo-3.20.4/) |
| [bytemuck](https://crates.io/crates/bytemuck/1.25.2) | 1.25.2 | transitive | Zlib OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/bytemuck-1.25.2/) |
| [bytes](https://crates.io/crates/bytes/1.12.2) | 1.12.2 | transitive | MIT | [Files](ThirdPartyLicenses/rust/bytes-1.12.2/) |
| [bytes-utils](https://crates.io/crates/bytes-utils/0.1.4) | 0.1.4 | transitive | Apache-2.0/MIT | [Files](ThirdPartyLicenses/rust/bytes-utils-0.1.4/) |
| [camino](https://crates.io/crates/camino/1.2.6) | 1.2.6 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/camino-1.2.6/) |
| [capstone](https://crates.io/crates/capstone/0.13.0) | 0.13.0 | direct | MIT | [Files](ThirdPartyLicenses/rust/capstone-0.13.0/) |
| [capstone-sys](https://crates.io/crates/capstone-sys/0.17.0) | 0.17.0 | transitive | MIT | [Files](ThirdPartyLicenses/rust/capstone-sys-0.17.0/) |
| [cc](https://crates.io/crates/cc/1.12.0) | 1.12.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/cc-1.12.0/) |
| [cexpr](https://crates.io/crates/cexpr/0.6.0) | 0.6.0 | transitive | Apache-2.0/MIT | [Files](ThirdPartyLicenses/rust/cexpr-0.6.0/) |
| [cfg-if](https://crates.io/crates/cfg-if/1.0.5) | 1.0.5 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/cfg-if-1.0.5/) |
| [cfg_aliases](https://crates.io/crates/cfg_aliases/0.2.2) | 0.2.2 | transitive | MIT | [Files](ThirdPartyLicenses/rust/cfg_aliases-0.2.2/) |
| [chrono](https://crates.io/crates/chrono/0.4.45) | 0.4.45 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/chrono-0.4.45/) |
| [clang-sys](https://crates.io/crates/clang-sys/1.9.1) | 1.9.1 | transitive | Apache-2.0 | [Files](ThirdPartyLicenses/rust/clang-sys-1.9.1/) |
| [clap](https://crates.io/crates/clap/4.6.10) | 4.6.10 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/clap-4.6.10/) |
| [clap_builder](https://crates.io/crates/clap_builder/4.6.10) | 4.6.10 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/clap_builder-4.6.10/) |
| [clap_complete](https://crates.io/crates/clap_complete/4.6.12) | 4.6.12 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/clap_complete-4.6.12/) |
| [clap_derive](https://crates.io/crates/clap_derive/4.6.9) | 4.6.9 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/clap_derive-4.6.9/) |
| [clap_lex](https://crates.io/crates/clap_lex/1.1.2) | 1.1.2 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/clap_lex-1.1.2/) |
| [clap_mangen](https://crates.io/crates/clap_mangen/0.2.33) | 0.2.33 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/clap_mangen-0.2.33/) |
| [cmake](https://crates.io/crates/cmake/0.1.58) | 0.1.58 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/cmake-0.1.58/) |
| [cobs](https://crates.io/crates/cobs/0.3.0) | 0.3.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/cobs-0.3.0/) |
| [colorchoice](https://crates.io/crates/colorchoice/1.0.5) | 1.0.5 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/colorchoice-1.0.5/) |
| [const_format](https://crates.io/crates/const_format/0.2.37) | 0.2.37 | transitive | Zlib | [Files](ThirdPartyLicenses/rust/const_format-0.2.37/) |
| [const_format_proc_macros](https://crates.io/crates/const_format_proc_macros/0.2.37) | 0.2.37 | transitive | Zlib | [Files](ThirdPartyLicenses/rust/const_format_proc_macros-0.2.37/) |
| [const_panic](https://crates.io/crates/const_panic/0.2.17) | 0.2.17 | transitive | Zlib | [Files](ThirdPartyLicenses/rust/const_panic-0.2.17/) |
| [constant_time_eq](https://crates.io/crates/constant_time_eq/0.6.2) | 0.6.2 | transitive | CC0-1.0 OR MIT-0 OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/constant_time_eq-0.6.2/) |
| [core-foundation-sys](https://crates.io/crates/core-foundation-sys/0.8.7) | 0.8.7 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/core-foundation-sys-0.8.7/) |
| [cpp_demangle](https://crates.io/crates/cpp_demangle/0.4.5) | 0.4.5 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/cpp_demangle-0.4.5/) |
| [cpufeatures](https://crates.io/crates/cpufeatures/0.2.17) | 0.2.17 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/cpufeatures-0.2.17/) |
| [cpufeatures](https://crates.io/crates/cpufeatures/0.3.1) | 0.3.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/cpufeatures-0.3.1/) |
| [crc32fast](https://crates.io/crates/crc32fast/1.5.6) | 1.5.6 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/crc32fast-1.5.6/) |
| [crossbeam-deque](https://crates.io/crates/crossbeam-deque/0.8.8) | 0.8.8 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/crossbeam-deque-0.8.8/) |
| [crossbeam-epoch](https://crates.io/crates/crossbeam-epoch/0.9.21) | 0.9.21 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/crossbeam-epoch-0.9.21/) |
| [crossbeam-utils](https://crates.io/crates/crossbeam-utils/0.8.23) | 0.8.23 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/crossbeam-utils-0.8.23/) |
| [crypto-common](https://crates.io/crates/crypto-common/0.1.7) | 0.1.7 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/crypto-common-0.1.7/) |
| [ctor](https://crates.io/crates/ctor/0.6.3) | 0.6.3 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/ctor-0.6.3/) |
| [ctor-proc-macro](https://crates.io/crates/ctor-proc-macro/0.0.7) | 0.0.7 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/ctor-proc-macro-0.0.7/) |
| [ctrlc](https://crates.io/crates/ctrlc/3.5.3) | 3.5.3 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/ctrlc-3.5.3/) |
| [derive-where](https://crates.io/crates/derive-where/1.7.0) | 1.7.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/derive-where-1.7.0/) |
| [digest](https://crates.io/crates/digest/0.10.7) | 0.10.7 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/digest-0.10.7/) |
| [dirs](https://crates.io/crates/dirs/6.0.0) | 6.0.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/dirs-6.0.0/) |
| [dirs-sys](https://crates.io/crates/dirs-sys/0.5.0) | 0.5.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/dirs-sys-0.5.0/) |
| [dispatch2](https://crates.io/crates/dispatch2/0.3.1) | 0.3.1 | transitive | Zlib OR Apache-2.0 OR MIT | Crate metadata only |
| [dotenvy](https://crates.io/crates/dotenvy/0.15.7) | 0.15.7 | transitive | MIT | [Files](ThirdPartyLicenses/rust/dotenvy-0.15.7/) |
| [dtor](https://crates.io/crates/dtor/0.1.1) | 0.1.1 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/dtor-0.1.1/) |
| [dtor-proc-macro](https://crates.io/crates/dtor-proc-macro/0.0.6) | 0.0.6 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/dtor-proc-macro-0.0.6/) |
| [edit-distance](https://crates.io/crates/edit-distance/2.2.2) | 2.2.2 | transitive | Apache-2.0 | [Files](ThirdPartyLicenses/rust/edit-distance-2.2.2/) |
| [either](https://crates.io/crates/either/1.19.0) | 1.19.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/either-1.19.0/) |
| [embedded-io](https://crates.io/crates/embedded-io/0.4.0) | 0.4.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/embedded-io-0.4.0/) |
| [embedded-io](https://crates.io/crates/embedded-io/0.6.1) | 0.6.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/embedded-io-0.6.1/) |
| [enum-map](https://crates.io/crates/enum-map/2.7.3) | 2.7.3 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [enum-map-derive](https://crates.io/crates/enum-map-derive/0.17.0) | 0.17.0 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [equivalent](https://crates.io/crates/equivalent/1.0.3) | 1.0.3 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/equivalent-1.0.3/) |
| [erased-serde](https://crates.io/crates/erased-serde/0.4.11) | 0.4.11 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/erased-serde-0.4.11/) |
| [errno](https://crates.io/crates/errno/0.3.15) | 0.3.15 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/errno-0.3.15/) |
| [fallible-iterator](https://crates.io/crates/fallible-iterator/0.3.0) | 0.3.0 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/fallible-iterator-0.3.0/) |
| [fastbloom](https://crates.io/crates/fastbloom/0.14.1) | 0.14.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/fastbloom-0.14.1/) |
| [fastrand](https://crates.io/crates/fastrand/2.5.0) | 2.5.0 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/fastrand-2.5.0/) |
| [find-msvc-tools](https://crates.io/crates/find-msvc-tools/0.1.16) | 0.1.16 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/find-msvc-tools-0.1.16/) |
| [flate2](https://crates.io/crates/flate2/1.1.11) | 1.1.11 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/flate2-1.1.11/) |
| [foldhash](https://crates.io/crates/foldhash/0.2.0) | 0.2.0 | transitive | Zlib | [Files](ThirdPartyLicenses/rust/foldhash-0.2.0/) |
| [fs2](https://crates.io/crates/fs2/0.4.3) | 0.4.3 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/fs2-0.4.3/) |
| [futures-core](https://crates.io/crates/futures-core/0.3.34) | 0.3.34 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/futures-core-0.3.34/) |
| [futures-task](https://crates.io/crates/futures-task/0.3.34) | 0.3.34 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/futures-task-0.3.34/) |
| [futures-util](https://crates.io/crates/futures-util/0.3.34) | 0.3.34 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/futures-util-0.3.34/) |
| [generic-array](https://crates.io/crates/generic-array/0.14.7) | 0.14.7 | transitive | MIT | [Files](ThirdPartyLicenses/rust/generic-array-0.14.7/) |
| [getrandom](https://crates.io/crates/getrandom/0.2.17) | 0.2.17 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/getrandom-0.2.17/) |
| [getrandom](https://crates.io/crates/getrandom/0.3.4) | 0.3.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/getrandom-0.3.4/) |
| [getrandom](https://crates.io/crates/getrandom/0.4.3) | 0.4.3 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/getrandom-0.4.3/) |
| [getset](https://crates.io/crates/getset/0.1.7) | 0.1.7 | transitive | MIT | [Files](ThirdPartyLicenses/rust/getset-0.1.7/) |
| [gimli](https://crates.io/crates/gimli/0.32.3) | 0.32.3 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/gimli-0.32.3/) |
| [gimli](https://crates.io/crates/gimli/0.34.0) | 0.34.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/gimli-0.34.0/) |
| [glob](https://crates.io/crates/glob/0.3.4) | 0.3.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/glob-0.3.4/) |
| [goblin](https://crates.io/crates/goblin/0.10.7) | 0.10.7 | transitive | MIT | [Files](ThirdPartyLicenses/rust/goblin-0.10.7/) |
| [hashbrown](https://crates.io/crates/hashbrown/0.16.1) | 0.16.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/hashbrown-0.16.1/) |
| [hashbrown](https://crates.io/crates/hashbrown/0.17.2) | 0.17.2 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/hashbrown-0.17.2/) |
| [heck](https://crates.io/crates/heck/0.5.0) | 0.5.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/heck-0.5.0/) |
| [hermit-abi](https://crates.io/crates/hermit-abi/0.5.3) | 0.5.3 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/hermit-abi-0.5.3/) |
| [hostname](https://crates.io/crates/hostname/0.4.2) | 0.4.2 | transitive | MIT | [Files](ThirdPartyLicenses/rust/hostname-0.4.2/) |
| [iana-time-zone](https://crates.io/crates/iana-time-zone/0.1.65) | 0.1.65 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/iana-time-zone-0.1.65/) |
| [iana-time-zone-haiku](https://crates.io/crates/iana-time-zone-haiku/0.1.2) | 0.1.2 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/iana-time-zone-haiku-0.1.2/) |
| [indexmap](https://crates.io/crates/indexmap/2.14.2) | 2.14.2 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/indexmap-2.14.2/) |
| [is_executable](https://crates.io/crates/is_executable/1.0.6) | 1.0.6 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/is_executable-1.0.6/) |
| [is_terminal_polyfill](https://crates.io/crates/is_terminal_polyfill/1.70.2) | 1.70.2 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/is_terminal_polyfill-1.70.2/) |
| [itertools](https://crates.io/crates/itertools/0.13.0) | 0.13.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/itertools-0.13.0/) |
| [itoa](https://crates.io/crates/itoa/1.0.19) | 1.0.19 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/itoa-1.0.19/) |
| [jobserver](https://crates.io/crates/jobserver/0.1.35) | 0.1.35 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/jobserver-0.1.35/) |
| [js-sys](https://crates.io/crates/js-sys/0.3.107) | 0.3.107 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/js-sys-0.3.107/) |
| [json](https://crates.io/crates/json/0.12.4) | 0.12.4 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/json-0.12.4/) |
| [just](https://crates.io/crates/just/1.40.0) | 1.40.0 | transitive | CC0-1.0 | [Files](ThirdPartyLicenses/rust/just-1.40.0/) |
| [konst](https://crates.io/crates/konst/0.2.20) | 0.2.20 | transitive | Zlib | [Files](ThirdPartyLicenses/rust/konst-0.2.20/) |
| [konst_macro_rules](https://crates.io/crates/konst_macro_rules/0.2.19) | 0.2.19 | transitive | Zlib | [Files](ThirdPartyLicenses/rust/konst_macro_rules-0.2.19/) |
| [lexiclean](https://crates.io/crates/lexiclean/0.0.1) | 0.0.1 | transitive | CC0-1.0 | [Files](ThirdPartyLicenses/rust/lexiclean-0.0.1/) |
| [libafl](https://crates.io/crates/libafl/0.15.4) | 0.15.4 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/libafl-0.15.4/) |
| [libafl_bolts](https://crates.io/crates/libafl_bolts/0.15.4) | 0.15.4 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/libafl_bolts-0.15.4/) |
| [libafl_derive](https://crates.io/crates/libafl_derive/0.15.4) | 0.15.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/libafl_derive-0.15.4/) |
| [libafl_qemu](https://crates.io/crates/libafl_qemu/0.15.4) | 0.15.4 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/libafl_qemu-0.15.4/) |
| [libafl_qemu_build](https://crates.io/crates/libafl_qemu_build/0.15.4) | 0.15.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/libafl_qemu_build-0.15.4/) |
| [libafl_qemu_sys](https://crates.io/crates/libafl_qemu_sys/0.15.4) | 0.15.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/libafl_qemu_sys-0.15.4/) |
| [libafl_targets](https://crates.io/crates/libafl_targets/0.15.4) | 0.15.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/libafl_targets-0.15.4/) |
| [libc](https://crates.io/crates/libc/0.2.191) | 0.2.191 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/libc-0.2.191/) |
| [libloading](https://crates.io/crates/libloading/0.8.9) | 0.8.9 | transitive | ISC | [Files](ThirdPartyLicenses/rust/libloading-0.8.9/) |
| [libm](https://crates.io/crates/libm/0.2.16) | 0.2.16 | transitive | MIT | [Files](ThirdPartyLicenses/rust/libm-0.2.16/) |
| [libredox](https://crates.io/crates/libredox/0.1.25) | 0.1.25 | transitive | MIT | [Files](ThirdPartyLicenses/rust/libredox-0.1.25/) |
| [libvharness_sys](https://crates.io/crates/libvharness_sys/0.15.4) | 0.15.4 | transitive | MIT | [Files](ThirdPartyLicenses/rust/libvharness_sys-0.15.4/) |
| [linux-raw-sys](https://crates.io/crates/linux-raw-sys/0.12.1) | 0.12.1 | transitive | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/linux-raw-sys-0.12.1/) |
| [lock_api](https://crates.io/crates/lock_api/0.4.14) | 0.4.14 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/lock_api-0.4.14/) |
| [log](https://crates.io/crates/log/0.4.35) | 0.4.35 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/log-0.4.35/) |
| [mach2](https://crates.io/crates/mach2/0.5.0) | 0.5.0 | transitive | BSD-2-Clause OR MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/mach2-0.5.0/) |
| [memchr](https://crates.io/crates/memchr/2.8.3) | 2.8.3 | transitive | Unlicense OR MIT | [Files](ThirdPartyLicenses/rust/memchr-2.8.3/) |
| [meminterval](https://crates.io/crates/meminterval/0.4.2) | 0.4.2 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/meminterval-0.4.2/) |
| [memmap2](https://crates.io/crates/memmap2/0.9.12) | 0.9.12 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/memmap2-0.9.12/) |
| [memoffset](https://crates.io/crates/memoffset/0.9.1) | 0.9.1 | transitive | MIT | [Files](ThirdPartyLicenses/rust/memoffset-0.9.1/) |
| [minimal-lexical](https://crates.io/crates/minimal-lexical/0.2.1) | 0.2.1 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/minimal-lexical-0.2.1/) |
| [miniz_oxide](https://crates.io/crates/miniz_oxide/0.8.9) | 0.8.9 | transitive | MIT OR Zlib OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/miniz_oxide-0.8.9/) |
| [miniz_oxide](https://crates.io/crates/miniz_oxide/0.9.1) | 0.9.1 | transitive | MIT OR Zlib OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/miniz_oxide-0.9.1/) |
| [nix](https://crates.io/crates/nix/0.30.1) | 0.30.1 | transitive | MIT | [Files](ThirdPartyLicenses/rust/nix-0.30.1/) |
| [nix](https://crates.io/crates/nix/0.32.0) | 0.32.0 | transitive | MIT | [Files](ThirdPartyLicenses/rust/nix-0.32.0/) |
| [nom](https://crates.io/crates/nom/7.1.3) | 7.1.3 | transitive | MIT | [Files](ThirdPartyLicenses/rust/nom-7.1.3/) |
| [num-traits](https://crates.io/crates/num-traits/0.2.19) | 0.2.19 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/num-traits-0.2.19/) |
| [num_cpus](https://crates.io/crates/num_cpus/1.17.0) | 1.17.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/num_cpus-1.17.0/) |
| [num_enum](https://crates.io/crates/num_enum/0.7.6) | 0.7.6 | transitive | BSD-3-Clause OR MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/num_enum-0.7.6/) |
| [num_enum_derive](https://crates.io/crates/num_enum_derive/0.7.6) | 0.7.6 | transitive | BSD-3-Clause OR MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/num_enum_derive-0.7.6/) |
| [objc2](https://crates.io/crates/objc2/0.6.5) | 0.6.5 | transitive | MIT | Crate metadata only |
| [objc2-encode](https://crates.io/crates/objc2-encode/4.1.0) | 4.1.0 | transitive | MIT | Crate metadata only |
| [object](https://crates.io/crates/object/0.37.3) | 0.37.3 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/object-0.37.3/) |
| [object](https://crates.io/crates/object/0.40.0) | 0.40.0 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/object-0.40.0/) |
| [once_cell](https://crates.io/crates/once_cell/1.21.4) | 1.21.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/once_cell-1.21.4/) |
| [once_cell_polyfill](https://crates.io/crates/once_cell_polyfill/1.70.2) | 1.70.2 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/once_cell_polyfill-1.70.2/) |
| [option-ext](https://crates.io/crates/option-ext/0.2.0) | 0.2.0 | transitive | MPL-2.0 | [Files](ThirdPartyLicenses/rust/option-ext-0.2.0/) |
| [parking_lot](https://crates.io/crates/parking_lot/0.12.5) | 0.12.5 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/parking_lot-0.12.5/) |
| [parking_lot_core](https://crates.io/crates/parking_lot_core/0.9.12) | 0.9.12 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/parking_lot_core-0.9.12/) |
| [paste](https://crates.io/crates/paste/1.0.15) | 1.0.15 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/paste-1.0.15/) |
| [percent-encoding](https://crates.io/crates/percent-encoding/2.3.2) | 2.3.2 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/percent-encoding-2.3.2/) |
| [pin-project-lite](https://crates.io/crates/pin-project-lite/0.2.18) | 0.2.18 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/pin-project-lite-0.2.18/) |
| [plain](https://crates.io/crates/plain/0.2.3) | 0.2.3 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/plain-0.2.3/) |
| [postcard](https://crates.io/crates/postcard/1.2.0) | 1.2.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/postcard-1.2.0/) |
| [ppv-lite86](https://crates.io/crates/ppv-lite86/0.2.21) | 0.2.21 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/ppv-lite86-0.2.21/) |
| [prettyplease](https://crates.io/crates/prettyplease/0.2.37) | 0.2.37 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/prettyplease-0.2.37/) |
| [proc-macro-crate](https://crates.io/crates/proc-macro-crate/3.5.0) | 3.5.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/proc-macro-crate-3.5.0/) |
| [proc-macro2](https://crates.io/crates/proc-macro2/1.0.107) | 1.0.107 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/proc-macro2-1.0.107/) |
| [quote](https://crates.io/crates/quote/1.0.47) | 1.0.47 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/quote-1.0.47/) |
| [r-efi](https://crates.io/crates/r-efi/5.3.0) | 5.3.0 | transitive | MIT OR Apache-2.0 OR LGPL-2.1-or-later | Crate metadata only |
| [r-efi](https://crates.io/crates/r-efi/6.0.0) | 6.0.0 | transitive | MIT OR Apache-2.0 OR LGPL-2.1-or-later | Crate metadata only |
| [rand](https://crates.io/crates/rand/0.8.8) | 0.8.8 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rand-0.8.8/) |
| [rand](https://crates.io/crates/rand/0.9.5) | 0.9.5 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rand-0.9.5/) |
| [rand_chacha](https://crates.io/crates/rand_chacha/0.3.1) | 0.3.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rand_chacha-0.3.1/) |
| [rand_chacha](https://crates.io/crates/rand_chacha/0.9.0) | 0.9.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rand_chacha-0.9.0/) |
| [rand_core](https://crates.io/crates/rand_core/0.6.4) | 0.6.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rand_core-0.6.4/) |
| [rand_core](https://crates.io/crates/rand_core/0.9.5) | 0.9.5 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rand_core-0.9.5/) |
| [rand_distr](https://crates.io/crates/rand_distr/0.4.3) | 0.4.3 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rand_distr-0.4.3/) |
| [rangemap](https://crates.io/crates/rangemap/1.9.0) | 1.9.0 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/rangemap-1.9.0/) |
| [rayon-core](https://crates.io/crates/rayon-core/1.13.0) | 1.13.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rayon-core-1.13.0/) |
| [redox_syscall](https://crates.io/crates/redox_syscall/0.5.18) | 0.5.18 | transitive | MIT | [Files](ThirdPartyLicenses/rust/redox_syscall-0.5.18/) |
| [redox_users](https://crates.io/crates/redox_users/0.5.3) | 0.5.3 | transitive | MIT | [Files](ThirdPartyLicenses/rust/redox_users-0.5.3/) |
| [regex](https://crates.io/crates/regex/1.13.2) | 1.13.2 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/regex-1.13.2/) |
| [regex-automata](https://crates.io/crates/regex-automata/0.4.19) | 0.4.19 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/regex-automata-0.4.19/) |
| [regex-syntax](https://crates.io/crates/regex-syntax/0.8.12) | 0.8.12 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/regex-syntax-0.8.12/) |
| [roff](https://crates.io/crates/roff/1.1.1) | 1.1.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/roff-1.1.1/) |
| [rustc-demangle](https://crates.io/crates/rustc-demangle/0.1.28) | 0.1.28 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/rustc-demangle-0.1.28/) |
| [rustc-hash](https://crates.io/crates/rustc-hash/2.1.3) | 2.1.3 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/rustc-hash-2.1.3/) |
| [rustc_version](https://crates.io/crates/rustc_version/0.4.1) | 0.4.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rustc_version-0.4.1/) |
| [rustix](https://crates.io/crates/rustix/1.1.6) | 1.1.6 | transitive | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/rustix-1.1.6/) |
| [rustversion](https://crates.io/crates/rustversion/1.0.23) | 1.0.23 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/rustversion-1.0.23/) |
| [ruzstd](https://crates.io/crates/ruzstd/0.8.3) | 0.8.3 | transitive | MIT | [Files](ThirdPartyLicenses/rust/ruzstd-0.8.3/) |
| [ryu](https://crates.io/crates/ryu/1.0.23) | 1.0.23 | transitive | Apache-2.0 OR BSL-1.0 | [Files](ThirdPartyLicenses/rust/ryu-1.0.23/) |
| [safe_arch](https://crates.io/crates/safe_arch/0.7.4) | 0.7.4 | transitive | Zlib OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/safe_arch-0.7.4/) |
| [scopeguard](https://crates.io/crates/scopeguard/1.2.0) | 1.2.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/scopeguard-1.2.0/) |
| [scroll](https://crates.io/crates/scroll/0.13.0) | 0.13.0 | transitive | MIT | [Files](ThirdPartyLicenses/rust/scroll-0.13.0/) |
| [scroll_derive](https://crates.io/crates/scroll_derive/0.13.2) | 0.13.2 | transitive | MIT | [Files](ThirdPartyLicenses/rust/scroll_derive-0.13.2/) |
| [semver](https://crates.io/crates/semver/1.0.28) | 1.0.28 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/semver-1.0.28/) |
| [serde](https://crates.io/crates/serde/1.0.229) | 1.0.229 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/serde-1.0.229/) |
| [serde_core](https://crates.io/crates/serde_core/1.0.229) | 1.0.229 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/serde_core-1.0.229/) |
| [serde_derive](https://crates.io/crates/serde_derive/1.0.229) | 1.0.229 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/serde_derive-1.0.229/) |
| [serde_json](https://crates.io/crates/serde_json/1.0.154) | 1.0.154 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/serde_json-1.0.154/) |
| [serde_spanned](https://crates.io/crates/serde_spanned/1.1.3) | 1.1.3 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/serde_spanned-1.1.3/) |
| [serde_yaml](https://crates.io/crates/serde_yaml/0.9.34+deprecated) | 0.9.34+deprecated | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/serde_yaml-0.9.34+deprecated/) |
| [serial_test](https://crates.io/crates/serial_test/3.5.0) | 3.5.0 | transitive | MIT | [Files](ThirdPartyLicenses/rust/serial_test-3.5.0/) |
| [serial_test_derive](https://crates.io/crates/serial_test_derive/3.5.0) | 3.5.0 | transitive | MIT | [Files](ThirdPartyLicenses/rust/serial_test_derive-3.5.0/) |
| [sha2](https://crates.io/crates/sha2/0.10.9) | 0.10.9 | direct | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/sha2-0.10.9/) |
| [shell-words](https://crates.io/crates/shell-words/1.1.1) | 1.1.1 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/shell-words-1.1.1/) |
| [shellexpand](https://crates.io/crates/shellexpand/3.1.2) | 3.1.2 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/shellexpand-3.1.2/) |
| [shlex](https://crates.io/crates/shlex/1.3.0) | 1.3.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/shlex-1.3.0/) |
| [shlex](https://crates.io/crates/shlex/2.0.1) | 2.0.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/shlex-2.0.1/) |
| [simd-adler32](https://crates.io/crates/simd-adler32/0.3.10) | 0.3.10 | transitive | MIT | [Files](ThirdPartyLicenses/rust/simd-adler32-0.3.10/) |
| [similar](https://crates.io/crates/similar/2.7.0) | 2.7.0 | transitive | Apache-2.0 | [Files](ThirdPartyLicenses/rust/similar-2.7.0/) |
| [siphasher](https://crates.io/crates/siphasher/1.0.4) | 1.0.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/siphasher-1.0.4/) |
| [slab](https://crates.io/crates/slab/0.4.12) | 0.4.12 | transitive | MIT | [Files](ThirdPartyLicenses/rust/slab-0.4.12/) |
| [smallvec](https://crates.io/crates/smallvec/1.16.6) | 1.16.6 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/smallvec-1.16.6/) |
| [snafu](https://crates.io/crates/snafu/0.8.9) | 0.8.9 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/snafu-0.8.9/) |
| [snafu-derive](https://crates.io/crates/snafu-derive/0.8.9) | 0.8.9 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/snafu-derive-0.8.9/) |
| [stable_deref_trait](https://crates.io/crates/stable_deref_trait/1.2.1) | 1.2.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/stable_deref_trait-1.2.1/) |
| [static_assertions](https://crates.io/crates/static_assertions/1.1.0) | 1.1.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/static_assertions-1.1.0/) |
| [strsim](https://crates.io/crates/strsim/0.11.1) | 0.11.1 | transitive | MIT | [Files](ThirdPartyLicenses/rust/strsim-0.11.1/) |
| [strum](https://crates.io/crates/strum/0.27.2) | 0.27.2 | transitive | MIT | [Files](ThirdPartyLicenses/rust/strum-0.27.2/) |
| [strum_macros](https://crates.io/crates/strum_macros/0.27.2) | 0.27.2 | transitive | MIT | [Files](ThirdPartyLicenses/rust/strum_macros-0.27.2/) |
| [syn](https://crates.io/crates/syn/2.0.119) | 2.0.119 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/syn-2.0.119/) |
| [syn](https://crates.io/crates/syn/3.0.10) | 3.0.10 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/syn-3.0.10/) |
| [syscall-numbers](https://crates.io/crates/syscall-numbers/4.0.3) | 4.0.3 | transitive | MIT | [Files](ThirdPartyLicenses/rust/syscall-numbers-4.0.3/) |
| [target](https://crates.io/crates/target/2.1.0) | 2.1.0 | transitive | CC0-1.0 | [Files](ThirdPartyLicenses/rust/target-2.1.0/) |
| [tempfile](https://crates.io/crates/tempfile/3.27.0) | 3.27.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/tempfile-3.27.0/) |
| [terminal_size](https://crates.io/crates/terminal_size/0.4.4) | 0.4.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/terminal_size-0.4.4/) |
| [thiserror](https://crates.io/crates/thiserror/2.0.21) | 2.0.21 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/thiserror-2.0.21/) |
| [thiserror-impl](https://crates.io/crates/thiserror-impl/2.0.21) | 2.0.21 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/thiserror-impl-2.0.21/) |
| [thread_local](https://crates.io/crates/thread_local/1.1.10) | 1.1.10 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/thread_local-1.1.10/) |
| [toml](https://crates.io/crates/toml/0.9.12+spec-1.1.0) | 0.9.12+spec-1.1.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/toml-0.9.12+spec-1.1.0/) |
| [toml_datetime](https://crates.io/crates/toml_datetime/0.7.5+spec-1.1.0) | 0.7.5+spec-1.1.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/toml_datetime-0.7.5+spec-1.1.0/) |
| [toml_datetime](https://crates.io/crates/toml_datetime/1.1.3+spec-1.1.0) | 1.1.3+spec-1.1.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/toml_datetime-1.1.3+spec-1.1.0/) |
| [toml_edit](https://crates.io/crates/toml_edit/0.25.21+spec-1.1.0) | 0.25.21+spec-1.1.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/toml_edit-0.25.21+spec-1.1.0/) |
| [toml_parser](https://crates.io/crates/toml_parser/1.1.7+spec-1.1.0) | 1.1.7+spec-1.1.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/toml_parser-1.1.7+spec-1.1.0/) |
| [toml_writer](https://crates.io/crates/toml_writer/1.2.0+spec-1.1.0) | 1.2.0+spec-1.1.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/toml_writer-1.2.0+spec-1.1.0/) |
| [tuple_list](https://crates.io/crates/tuple_list/0.1.3) | 0.1.3 | transitive | MIT | [Files](ThirdPartyLicenses/rust/tuple_list-0.1.3/) |
| [twox-hash](https://crates.io/crates/twox-hash/2.1.5) | 2.1.5 | transitive | MIT | [Files](ThirdPartyLicenses/rust/twox-hash-2.1.5/) |
| [typed-arena](https://crates.io/crates/typed-arena/2.0.2) | 2.0.2 | transitive | MIT | [Files](ThirdPartyLicenses/rust/typed-arena-2.0.2/) |
| [typed-builder](https://crates.io/crates/typed-builder/0.22.0) | 0.22.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/typed-builder-0.22.0/) |
| [typed-builder-macro](https://crates.io/crates/typed-builder-macro/0.22.0) | 0.22.0 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/typed-builder-macro-0.22.0/) |
| [typeid](https://crates.io/crates/typeid/1.0.3) | 1.0.3 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/typeid-1.0.3/) |
| [typenum](https://crates.io/crates/typenum/1.20.1) | 1.20.1 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/typenum-1.20.1/) |
| [typewit](https://crates.io/crates/typewit/1.15.2) | 1.15.2 | transitive | Zlib | [Files](ThirdPartyLicenses/rust/typewit-1.15.2/) |
| [uds](https://crates.io/crates/uds/0.4.2) | 0.4.2 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/uds-0.4.2/) |
| [unicode-ident](https://crates.io/crates/unicode-ident/1.0.27) | 1.0.27 | transitive | (MIT OR Apache-2.0) AND Unicode-3.0 | [Files](ThirdPartyLicenses/rust/unicode-ident-1.0.27/) |
| [unicode-segmentation](https://crates.io/crates/unicode-segmentation/1.13.3) | 1.13.3 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/unicode-segmentation-1.13.3/) |
| [unicode-width](https://crates.io/crates/unicode-width/0.2.3) | 0.2.3 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/unicode-width-0.2.3/) |
| [unicode-xid](https://crates.io/crates/unicode-xid/0.2.6) | 0.2.6 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/unicode-xid-0.2.6/) |
| [unsafe-libyaml](https://crates.io/crates/unsafe-libyaml/0.2.11) | 0.2.11 | transitive | MIT | [Files](ThirdPartyLicenses/rust/unsafe-libyaml-0.2.11/) |
| [unty](https://crates.io/crates/unty/0.0.4) | 0.0.4 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/unty-0.0.4/) |
| [utf8parse](https://crates.io/crates/utf8parse/0.2.2) | 0.2.2 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/utf8parse-0.2.2/) |
| [uuid](https://crates.io/crates/uuid/1.29.3) | 1.29.3 | transitive | Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/uuid-1.29.3/) |
| [version_check](https://crates.io/crates/version_check/0.9.5) | 0.9.5 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/version_check-0.9.5/) |
| [virtue](https://crates.io/crates/virtue/0.0.18) | 0.0.18 | transitive | MIT | [Files](ThirdPartyLicenses/rust/virtue-0.0.18/) |
| [wait-timeout](https://crates.io/crates/wait-timeout/0.2.1) | 0.2.1 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/wait-timeout-0.2.1/) |
| [wasi](https://crates.io/crates/wasi/0.11.1+wasi-snapshot-preview1) | 0.11.1+wasi-snapshot-preview1 | transitive | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/wasi-0.11.1+wasi-snapshot-preview1/) |
| [wasip2](https://crates.io/crates/wasip2/1.0.4+wasi-0.2.12) | 1.0.4+wasi-0.2.12 | transitive | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/wasip2-1.0.4+wasi-0.2.12/) |
| [wasm-bindgen](https://crates.io/crates/wasm-bindgen/0.2.130) | 0.2.130 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/wasm-bindgen-0.2.130/) |
| [wasm-bindgen-macro](https://crates.io/crates/wasm-bindgen-macro/0.2.130) | 0.2.130 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/wasm-bindgen-macro-0.2.130/) |
| [wasm-bindgen-macro-support](https://crates.io/crates/wasm-bindgen-macro-support/0.2.130) | 0.2.130 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/wasm-bindgen-macro-support-0.2.130/) |
| [wasm-bindgen-shared](https://crates.io/crates/wasm-bindgen-shared/0.2.130) | 0.2.130 | transitive | MIT OR Apache-2.0 | [Files](ThirdPartyLicenses/rust/wasm-bindgen-shared-0.2.130/) |
| [which](https://crates.io/crates/which/8.0.6) | 8.0.6 | transitive | MIT | [Files](ThirdPartyLicenses/rust/which-8.0.6/) |
| [wide](https://crates.io/crates/wide/0.7.33) | 0.7.33 | transitive | Zlib OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/wide-0.7.33/) |
| [winapi](https://crates.io/crates/winapi/0.3.9) | 0.3.9 | transitive | MIT/Apache-2.0 | [Files](ThirdPartyLicenses/rust/winapi-0.3.9/) |
| [winapi-i686-pc-windows-gnu](https://crates.io/crates/winapi-i686-pc-windows-gnu/0.4.0) | 0.4.0 | transitive | MIT/Apache-2.0 | Crate metadata only |
| [winapi-x86_64-pc-windows-gnu](https://crates.io/crates/winapi-x86_64-pc-windows-gnu/0.4.0) | 0.4.0 | transitive | MIT/Apache-2.0 | Crate metadata only |
| [windows](https://crates.io/crates/windows/0.62.2) | 0.62.2 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-collections](https://crates.io/crates/windows-collections/0.3.2) | 0.3.2 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-core](https://crates.io/crates/windows-core/0.62.2) | 0.62.2 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-future](https://crates.io/crates/windows-future/0.3.2) | 0.3.2 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-implement](https://crates.io/crates/windows-implement/0.60.2) | 0.60.2 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-interface](https://crates.io/crates/windows-interface/0.59.3) | 0.59.3 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-link](https://crates.io/crates/windows-link/0.2.1) | 0.2.1 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-numerics](https://crates.io/crates/windows-numerics/0.3.1) | 0.3.1 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-result](https://crates.io/crates/windows-result/0.4.1) | 0.4.1 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-strings](https://crates.io/crates/windows-strings/0.5.1) | 0.5.1 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-sys](https://crates.io/crates/windows-sys/0.61.2) | 0.61.2 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [windows-threading](https://crates.io/crates/windows-threading/0.2.1) | 0.2.1 | transitive | MIT OR Apache-2.0 | Crate metadata only |
| [winnow](https://crates.io/crates/winnow/0.7.15) | 0.7.15 | transitive | MIT | [Files](ThirdPartyLicenses/rust/winnow-0.7.15/) |
| [winnow](https://crates.io/crates/winnow/1.0.5) | 1.0.5 | transitive | MIT | [Files](ThirdPartyLicenses/rust/winnow-1.0.5/) |
| [wit-bindgen](https://crates.io/crates/wit-bindgen/0.57.1) | 0.57.1 | transitive | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/wit-bindgen-0.57.1/) |
| [xxhash-rust](https://crates.io/crates/xxhash-rust/0.8.21) | 0.8.21 | transitive | BSL-1.0 | [Files](ThirdPartyLicenses/rust/xxhash-rust-0.8.21/) |
| [zerocopy](https://crates.io/crates/zerocopy/0.8.66) | 0.8.66 | transitive | BSD-2-Clause OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/zerocopy-0.8.66/) |
| [zerocopy-derive](https://crates.io/crates/zerocopy-derive/0.8.66) | 0.8.66 | transitive | BSD-2-Clause OR Apache-2.0 OR MIT | [Files](ThirdPartyLicenses/rust/zerocopy-derive-0.8.66/) |
| [zlib-rs](https://crates.io/crates/zlib-rs/0.6.9) | 0.6.9 | transitive | Zlib | [Files](ThirdPartyLicenses/rust/zlib-rs-0.6.9/) |
| [zmij](https://crates.io/crates/zmij/1.0.23) | 1.0.23 | transitive | MIT | [Files](ThirdPartyLicenses/rust/zmij-1.0.23/) |

## Python 3.14 resolution differences

- `pymdown-extensions`: Python 3.11 selected `12.3`; Python 3.14 selected `13.1.2`. The latter wheel notice is at [`ThirdPartyLicenses/python/pymdown-extensions-13.1.2/`](ThirdPartyLicenses/python/pymdown-extensions-13.1.2/).
