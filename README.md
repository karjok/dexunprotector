<h1 align="center">
  <img src="assets/banner.svg" width="480" alt="dex(un)protector — Peel the shell. Reveal the core.">
</h1>

<p align="center">
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/version-2.0.0-1f6feb?style=flat-square" alt="Version 2.0.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-2ea44f?style=flat-square" alt="GPL-3.0-or-later"></a>
</p>

`dex(un)protector` is a static-first command-line tool and Python library for Android packages protected by DexProtector. It resolves the 44-byte container header, scans shipped assets for encrypted DEX frames, repairs DEX metadata, and writes both the APK's public `classes*.dex` and the recovered private payload. For native-core builds it also decrypts the string table and substitutes the literals into jadx output, with the original index kept as a comment. The command and Python package are both named `dexunprotector`.

> Use this project only on applications you own or are authorized to analyze. Extracting protected code may be restricted by law, contracts, or terms of service.

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#whats-new-in-20">What's New</a> ·
  <a href="#key-features">Features</a> ·
  <a href="#scope-and-limitations">Limitations</a> ·
  <a href="#architecture-and-workflow">Architecture</a> ·
  <a href="#requirements">Requirements</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#practical-examples">Examples</a> ·
  <a href="#troubleshooting">Troubleshooting</a> ·
  <a href="#development-and-testing">Development</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#license">License</a>
</p>

## Overview

DexProtector moves application bytecode out of plaintext `classes*.dex` files and into protected container assets, leaving small native-backed stubs behind. Recovering the original code requires locating the container, obtaining or deriving its key material, decrypting the frame, and repairing the DEX header that the packer altered.

`dex(un)protector` automates that workflow. A normal run does not launch the target app and does not require a device. For builds carrying the DexProtector native core, the header and string profile are derived offline from the APK bytes by emulating the core's shipped ARM64 stages and its build-local registry/key-9/bootstrap conversions. No per-build key profile is compiled into the generic path. Other key sources are an explicitly supplied header, a fingerprint-keyed database, or an opt-in runtime capture from a rooted arm64 device.

The same pipeline handles split APK sets and `.apks`, `.xapk`, and `.apkm` bundles. Assets are collected across the whole set, while the signing certificate and plaintext stub context are taken from the base APK. Extracted DEX files are deduplicated, structurally validated, and checksum-repaired before being written.

It is intended for security researchers, reverse engineers, and application teams analyzing their own builds. The Python extractor contains no network client and does not upload artifacts; device workflows use `adb`.

## What's new in 2.0

Version 2.0 promotes the generic offline extractor and automatic JADX reconstruction path into the default workflow. Compared with 1.x:

- **Generic ARM64 native-core derivation.** APK-only discovery and emulation now derive container headers and string decryptors for the observed C1, C2, S, and classic S families without per-build asset hashes, certificates, class names, or fixed addresses. Legacy profile helpers remain for compatibility and self-tests.
- **Broader static string recovery.** Native `s()` emulation, compatible 17.x resource tables (ChaCha20-Poly1305 and legacy layouts), and classic `se.dat` tables are covered. `strings.tsv` and `access.tsv` consolidate DEX call-site indexes, decrypted plaintext, original tokens, callers, and JADX file/line positions.
- **Automatic JADX reconstruction.** `--jadx` substitutes resolved literals with original-token and ID comments, falls back to generic `Protected*.s` / `Lib*.a`/`Lib*.i` patterns, maps JADX-renamed, nested, and anonymous classes back to DEX descriptors (including package aliases), repairs existing placeholder annotations, and keeps access markers idempotent.
- **Hardened detection and variant handling.** Protector marker checks distinguish DexProtector from unrelated asset packs, unprotected APKs get a clear warning, unsupported native ABIs fail explicitly, and generic native discovery covers updated message-toggle and key-block layouts.
- **CLI and runtime fixes.** Improved progress, quiet, and verbose output; clean Ctrl+C exit (`130`); correct DEX modified-UTF-8 NUL token indexing; captured-key persistence that accepts list and object key databases; and explicit string headers preserved across `--runtime` retries.

## Key features

### Key acquisition

- **Offline native-core derivation.** The generic chain unpacks `libdexprotector.so`'s inner core with Unicorn, discovers the PRK/signature/resource/self-hash stages and dispatcher features from the shipped ARM64 code, executes key-9/bootstrap Dalvik mixers statically, and derives the container header and string decryptor from APK bytes alone. It covers the observed native-core families (C1, C2, S, and classic S) without per-build asset hashes, certificates, class names, or fixed addresses. Legacy profile helpers remain only for compatibility and self-tests. The default mode is automatic, with strict and disabled modes available.
- **Protector marker probe.** Before extraction, the APK set is checked for `libdexprotector.so` and protected asset markers (`assets/se.dat`, `assets/classes.dex.dat`, `assets/dp.arm-v7.so.dat`, `assets/dp.mp3`, `assets/dp_db.mp3`, or `assets/assets.dat` paired with a DEX containing a `dexprotector` marker). A normal automatic run with selected assets still emits the APK's plaintext public DEX, reports the APK as unprotected, and shows the warning `no DexProtector artifacts found; APK is not protected by DexProtector` even without `-v` (unless `-q` suppresses console warnings).
- **Fingerprint key database.** Entries can be matched by asset SHA-256, signer certificate SHA-256, or APK SHA-256. The bundled database and the per-user database are merged for normal runs.
- **Explicit header input.** A known 44-byte key/nonce header can be supplied as 88 hex characters, bypassing container-header derivation and database lookup. String-profile derivation is still attempted unless `--no-derive` or explicit string headers are used.
- **Opt-in runtime capture.** On a rooted arm64 device, a small native helper locates the live ChaCha8 decryptor, captures the key and nonce with a hardware breakpoint, and validates the result against the pulled APK before saving it.

### Container recovery

- **Offset-independent frame location.** Assets are scanned for encrypted or plaintext zstd/DEX magic rather than relying on a fixed container offset. Both stream frames and explicitly mapped Poly1305 frames are supported.
- **Multiple payload encodings.** ChaCha8-encrypted zstd frames (with or without a four-byte size prefix), raw DEX frames, plaintext DEX, and ChaCha20-Poly1305 sealed frames can be processed.
- **Broad asset coverage.** Files under `assets/` of at least 1 MiB, plus any `.dat`, `.bin`, or `.mp3` entry anywhere in the APK, are considered container candidates. Small containers using those extensions are handled.
- **Split-set aware.** A single APK, a recursively searched directory of APKs, or an `.apks`/`.xapk`/`.apkm` bundle is treated as one input set. Assets are collected from every APK, the certificate and stub context come from the base APK, and output is grouped under the base APK's file stem.

### DEX output

- **Public and decrypted DEX.** The APK's plaintext `classes*.dex` are written as `public_*.dex` (loader and libraries), while the recovered protected payload is written as `decrypted_*.dex`. Identical payloads are deduplicated.
- **Structural validation.** DEX headers, section bounds, and the `map_list` are checked before a candidate is accepted.
- **Metadata repair.** The Adler-32 checksum and SHA-1 signature are recomputed so extracted files are valid DEX containers.
- **Deduplication and classification.** Identical DEX files are written once. Outputs are prefixed `public_` or `decrypted_` to show which layer they came from. The `KIND` value and recovered filenames classify each DEX as the application DEX, a numbered app DEX, a multidex fragment, or a numbered `dexN` fragment based on the manifest package and class descriptors.

### Analysis hand-off

- **Consolidated maps at the app root.** `strings.tsv` and `access.tsv` are written in the app output folder. `strings.tsv` has `index`, `placeholder`, `plaintext`, `original`, `dex`, `caller`, `file`, and `line`; `access.tsv` has `index`, `dex`, `caller`, `file`, and `line`. The `file` and `line` columns are filled when jadx sources exist.
- **Static string decryption.** Native-core builds use an emulated `s()` decoder for the caller-bound string table; current resource-table payloads are authenticated with ChaCha20-Poly1305 before any zero-padding structural check. Classic `se.dat` builds use an L3-derived AES-128 key, the caller-class Java hash, and the classic byte transform. No device is involved.
- **Explicit string headers for compatible 17.x builds.** `--table-header` (44 bytes) and `--string-header` (66 bytes) run the 17.x-format string pipeline on any build whose two PRF headers are known. A build that changed the table layout or cipher needs native-handler support or an explicit compatible profile; the header override alone is not enough.
- **Automatic jadx annotation.** `--jadx` decompiles every extracted DEX (public and decrypted) and rewrites the sources so resolved literals appear as real Java strings, with the original encrypted literal and string ID kept in a trailing comment (for example `"text" /* original: "\u0001"; id: <STR:0001> */`). Unresolved literals keep their original code and an ID comment; no separate pass or manual mapping is needed.
- **jadx-gui project.** With `--jadx`, the tool also writes `<app>.jadx`, a jadx-gui project that opens both the public and decrypted DEX in one window and expands the `Inputs → Files` tree so each DEX is visible as its own entry.
- **Progress feedback.** Long steps print status lines (asset scan, DEX writes, string table, each jadx input, annotation, maps); `-q` suppresses them.
- **Index maps as a fallback.** When stub patterns are discoverable but the string layer cannot be derived, `strings.tsv` still exposes the encoded index and caller for later resolution, and the `plaintext` column stays empty.

### Interfaces and operations

- **CLI and Python API.** The same extraction pipeline is available through the `dexunprotector` command and through `unprotect()`, `unprotect_all()`, `pull_package()`, and `capture()`.
- **Static-first by default.** Runtime capture is never attempted unless `--runtime` or `--capture` is used.
- **Installed-package pulls.** A package name is recognized as a target and pulled with `adb`, including split APKs, typically requiring a root shell on production devices.
- **Built-in self-tests.** `--selftest` verifies the ChaCha8 implementation and the derivation primitives against known vectors.
- **Readable reports.** The CLI prints container locations, per-DEX class/string counts, sizes, truncated SHA-256 values, written files, map paths, and a summary. Quiet, no-banner, and no-color modes are available.

## Scope and limitations

- **Native-core family coverage.** Generic offline derivation covers the observed C1, C2, S, and classic S families (neutral labels A, B, C, E, F, G, H, X2, and X3) using APK bytes only. A new native-core family with changed stage patterns needs generic discovery extensions in `native_chain.py`, a database entry, a known header, or runtime capture.
- **Code extraction, not full unpacking.** The tool recovers DEX and, for the observed families, the string table. It does not decrypt APK resources, arbitrary protected assets, or native code. It does not remove RASP, anti-debug, anti-tamper, or integrity checks.
- **String and Hide-Access layers.** For the observed families the string tables are decrypted and substituted into jadx sources. Hide-Access calls remain indices everywhere. The maps make those calls traceable; they do not resolve Hide-Access targets.
- **Static native-core emulation is arm64-only.** The outer/inner ARM64 emulation and generic native discovery require an arm64-v8a `libdexprotector.so`. ARM32 (`armeabi-v7a`), x86, and other ABI-only protected builds are rejected by the native derivation step with an unsupported-ABI warning or error.
- **Runtime capture is arm64-only.** It requires a rooted device, a compatible protector core, and `perf_event_paranoid` set to `1` or lower.
- **AAB is not handled directly.** Convert an Android App Bundle to an `.apks` set with bundletool before extraction.
- **Heuristic asset discovery.** Only files under `assets/` of at least 1 MiB and files anywhere in the APK with `.dat`, `.bin`, or `.mp3` extensions are considered. Files under `assets/` below 1 MiB without one of those extensions, and files outside `assets/` without one of those extensions, are not scanned.
- **Build-specific class names.** The native string decryptor and Hide-Access class are discovered from the plaintext stub by signature, not by name. Renamed stub classes are handled by discovery, and annotation falls back to generic `Protected*.s` and `Lib*.a`/`Lib*.i` patterns when discovery returns nothing.

## Architecture and workflow

The extractor is deliberately artifact-driven. A normal run reads the APK ZIP entries, signing certificate, plaintext stub DEX, and protected assets. It resolves a header, uses that header to find and decrypt candidate frames, and emits valid DEX files plus analysis metadata. The application is not executed during this path.

### Execution lifecycle

1. **Resolve targets.** A target can be an APK, a split directory, an `.apks`/`.xapk`/`.apkm` bundle, or an installed package name. Package names are pulled with `adb`.
2. **Collect artifacts.** The tool reads all selected assets from every APK in the set and computes fingerprints used for derivation and key-database matching.
3. **Resolve a header.** An explicit header wins. Otherwise automatic or strict native-core derivation is attempted, followed by the key database. On a key miss, runtime capture is attempted only when explicitly allowed and the target has DexProtector markers.
4. **Locate and decrypt frames.** With a header, assets are scanned for encrypted or plaintext zstd/DEX magic. Matching frames are decrypted with ChaCha8 and decompressed, decrypted as ChaCha20-Poly1305 sealed frames, or accepted as raw/plaintext DEX.
5. **Validate and repair.** Each candidate is checked for DEX structure and `map_list` consistency. The checksum and signature are recomputed and duplicate DEX files are discarded.
6. **Write and analyze.** DEX files are classified and written with `public_`/`decrypted_` prefixes. `strings.tsv` and `access.tsv` are generated when the stub patterns can be discovered. With `--jadx`, all emitted DEX are decompiled, resolved literals are substituted into the sources, and a jadx-gui project is written.
7. **Report.** The CLI prints per-target details and a summary. For a normal extraction run, the exit status reflects whether at least one DEX was extracted.

### Workflow

```mermaid
flowchart TD
    START(["dexunprotector target(s)"]) --> RESOLVE{"Target kind?"}
    RESOLVE -->|"APK, directory, or bundle"| LOAD["Collect APKs from file, recursive directory,<br/>or expanded APKS / XAPK / APKM bundle"]
    RESOLVE -->|"Installed package name"| PULL["adb: pm path<br/>pull base and split APKs"]
    PULL --> LOAD
    LOAD --> ASSETS["Read selected assets<br/>assets/ at least 1 MiB, *.dat, *.bin, *.mp3"]
    ASSETS --> HASASSETS{"Assets found?"}
    HASASSETS -->|"No"| ERRASSET["Report 'no large assets found'"]
    HASASSETS -->|"Yes"| HEADERMODE{"Explicit --header?"}

    HEADERMODE -->|"Yes"| HEADER["Use 44-byte header"]
    HEADERMODE -->|"No"| DERIVE{"Derivation mode"}
    DERIVE -->|"--derive or auto"| NATIVE["Unpack native core and discover<br/>PRK/signature/resource/self-hash stages"]
    NATIVE --> NATIVEOK{"Native header derived?"}
    NATIVEOK -->|"Yes"| HEADER
    NATIVEOK -->|"No"| STRICT{"Strict --derive?"}
    STRICT -->|"Yes"| ERRKEY["Report 'no key'"]
    STRICT -->|"No"| DB["Look up key database<br/>asset, then certificate, then APK SHA-256"]
    DERIVE -->|"--no-derive"| DB
    DB --> DBOK{"Key entry found?"}
    DBOK -->|"Yes"| HEADER
    DBOK -->|"No"| RUNTIME{"--runtime and protected?"}
    RUNTIME -->|"Yes"| CAPTURE["Capture header with adb<br/>validate against target APK(s)"]
    CAPTURE --> CAPOK{"Valid key?"}
    CAPOK -->|"Yes"| HEADER
    CAPOK -->|"No"| NOHEADER
    RUNTIME -->|"No"| NOHEADER

    HEADER --> SCAN["Scan assets for encrypted or plaintext<br/>zstd, DEX, and Poly1305 frame magic"]
    SCAN --> DECRYPT["ChaCha8 decrypt + zstd decompress,<br/>Poly1305 open, or raw/plaintext DEX"]
    DECRYPT --> VALIDATE["Validate DEX and map_list<br/>repair Adler-32 and SHA-1"]
    VALIDATE --> CANDIDATES["Decrypted DEX candidates"]
    HEADER --> PUBLIC["Collect public classes*.dex<br/>from the base APK"]
    NOHEADER["No header available"] --> PUBLIC

    CANDIDATES --> DEDUPE["Deduplicate by SHA-256<br/>label public / decrypted"]
    PUBLIC --> DEDUPE
    DEDUPE --> WRITE["Write DEX files"]
    WRITE --> STRINGS["Derive and decrypt string table<br/>native, AEAD, or classic layout"]
    STRINGS --> MAPS["Write strings.tsv / access.tsv"]
    MAPS --> ANALYSIS{"--jadx?"}
    ANALYSIS -->|"No"| REPORT["Build report"]
    ANALYSIS -->|"Yes"| JADX["Decompile every emitted DEX"]
    JADX --> ANNOTATE["Substitute resolved literals<br/>keep <STR:...> comments"]
    ANNOTATE --> PROJECT["Write <app>.jadx project"]
    PROJECT --> REPORT

    REPORT --> RESULT{"Any DEX extracted?"}
    RESULT -->|"Yes"| OK(["Exit 0"])
    RESULT -->|"No"| FAIL(["Exit 1"])
    ERRASSET --> FAIL
    ERRKEY --> FAIL
```

### Components

| Module | Responsibility |
| --- | --- |
| `cli.py` | Argument parsing, target dispatch, key-miss runtime capture, and presentation. |
| `core.py` | `unprotect()` / `unprotect_all()` orchestration, header resolution, frame extraction, deduplication, classification, map/project output, and `Report` construction. |
| `apk.py` | APK/ZIP inspection, split and bundle expansion, asset selection, signer certificate extraction, manifest package parsing, and `adb` pulls. |
| `derive.py`, `derive_profile.py` | Public derivation API: generic native-core derivation is authoritative; legacy profile vectors remain for compatibility and self-tests. |
| `native.py`, `native_chain.py`, `dalvik.py` | Outer/inner ARM64 emulation with Unicorn, generic core-stage and dispatcher discovery, resource/key-9/classic conversion, and static Dalvik execution for build-local mixers. |
| `keys.py` | Bundled and per-user key database loading, merging, fingerprint lookup, and user database path selection. |
| `container.py`, `chacha.py` | Frame scanning, ChaCha8 keystream generation, zstd decompression, raw DEX framing, and ChaCha20-Poly1305 frame decryption. |
| `dex.py` | DEX header validation, `map_list` checks, checksum/signature repair, and class/package helpers. |
| `strings.py` | Static string-table location, AEAD/legacy table parsing, classic AES-128-CTR entry decryption, and call-site matching; native handlers are emulated through `native_chain.py`. |
| `stub.py`, `dexmap.py`, `reconstruct.py` | Discovery of native string/Hide-Access methods, DEX call-site scanning, jadx source annotation, and source-position collection. |
| `runtime.py`, `runtime/capture.c` | Optional device capture orchestration and the arm64 helper that reads the live key material. |
| `ui.py` | Banner, status lines, tables, warnings, and summary formatting. |

```mermaid
flowchart LR
    CLI["cli.py<br/>parse and dispatch"] --> CORE["core.py<br/>extraction pipeline"]
    CLI --> UI["ui.py<br/>console report"]
    CLI --> RUNTIME["runtime.py<br/>optional device capture"]

    CORE --> APK["apk.py<br/>APK, splits, bundles, adb, cert"]
    CORE --> DERIVE["derive.py + native_chain.py<br/>generic native-core derivation"]
    CORE --> KEYS["keys.py<br/>fingerprint key database"]
    CORE --> CONTAINER["container.py<br/>frame scan and decrypt"]
    CORE --> DEX["dex.py<br/>validate and repair"]
    CORE --> STUB["stub.py<br/>discover native methods"]
    CORE --> DEXMAP["dexmap.py<br/>DEX call-site scan"]
    CORE --> STRINGS["strings.py<br/>string table decryption"]
    CORE --> RECON["reconstruct.py<br/>jadx annotation"]

    CONTAINER --> CHACHA["chacha.py<br/>ChaCha8 keystream"]
    DERIVE -.->|"string headers"| STRINGS
    DERIVE --> APK
    KEYS --> APK
    STUB -.->|"method patterns"| DEXMAP
    STUB -.->|"method patterns"| RECON
    RUNTIME --> APK
    RUNTIME --> CONTAINER
    CORE -.->|"Report"| CLI
    CLI -.->|"rendered output"| UI
    CORE -.->|"--jadx"| JADX["jadx<br/>external tool"]
    JADX -.->|"Java sources"| RECON
    RUNTIME -.-> ADB["adb + capture helper<br/>external device"]
```

### Generic native-core derivation

The extractor resolves the protected header and string profile from the APK
bytes without per-build key constants:

| Stage | Generic implementation |
| --- | --- |
| Outer loader | Emulates the ARM64 loader in `libdexprotector.so` to unpack, relocate, and wipe the inner core. |
| PRK stages | Discovers and calls the shipped top-HMAC, APK signing-scheme mix, public `classes*.dex` resource mix, and core self-hash stage. |
| C1/C2 families | Decrypts registry entry 9 with the discovered resource-9 label, executes the bootstrap DEX mixer statically, runs the L1/L2/L3 ladder, derives the container header, and emulates the native `s()` string decoder. |
| S family | Decrypts the key-9 helper DEX with the discovered keyed hash and bundle decryptor, resolves the native `wt` constant, executes the Dalvik mixer, walks dispatcher features, and emulates the native `s()` decoder. |
| Classic S family | Extracts public DEX static byte arrays via Dalvik `<clinit>`, derives the helper-bundle key, decrypts the helper DEX, executes its mixer with the fake-JNI native constant and public helper methods, validates the classic header, and decrypts `se.dat`. |

The legacy profile helpers in `derive_profile.py`/`derive.py` remain only for
compatibility and `--selftest` vectors; successful derivation for the observed
families A, B, C, E, F, G, H, X2, and X3 uses the generic native path.

### Runtime capture path

Runtime capture is a separate, opt-in path for builds that cannot be handled statically. The helper is pushed to the device, the target app is force-stopped and relaunched, and a hardware breakpoint is attached to the ChaCha8 decryptor found by a 16-byte prologue pattern. The helper reads the key and nonce from the decryptor registers and prints them as a candidate header. The Python side then validates each candidate against the target APK(s) (pulling them first when capturing an installed package) by attempting to decrypt their containers.

```mermaid
sequenceDiagram
    autonumber
    participant CLI
    participant RT as runtime.py
    participant ADB as adb
    participant DEV as Rooted arm64 device
    participant VAL as APK validator

    CLI->>RT: capture(package, serial, wait_ms, capture_ms)
    RT->>ADB: adb devices
    ADB-->>RT: connected devices
    RT->>ADB: getprop ro.product.cpu.abi
    ADB-->>RT: arm64-v8a
    RT->>ADB: pm path package
    ADB-->>RT: base and split APK paths
    RT->>ADB: push capture helper
    RT->>ADB: su -c "force-stop, launch, run helper"
    ADB->>DEV: start app and attach hardware breakpoint
    DEV-->>ADB: candidate header
    ADB-->>RT: capture log
    RT->>ADB: pull APKs unless a local APK was supplied
    RT->>VAL: scan frames and decrypt with each candidate
    VAL-->>RT: candidates that produce DEX
    RT-->>CLI: CaptureResult with best key, all keys, and log
```

Capture is never attempted by a normal static run. Use `--runtime` to allow it on a key miss, or `--capture` for a dedicated capture run. See [Requirements](#requirements) for the device prerequisites.

## Requirements

### Base requirements

| Requirement | Details |
| --- | --- |
| Python | 3.10 or newer. The code uses modern type annotations and `importlib.resources`. |
| Host operating system | Linux, macOS, or Windows for the Python CLI and library. Device workflows additionally require `adb`; the helper build script is POSIX shell. |
| Python packages | `capstone>=5.0`, `pycryptodome>=3.20`, `unicorn>=2.1`, and `zstandard>=0.22`, installed automatically with the package. |
| Memory | All selected assets are read fully into memory. Peak usage scales with the total size of selected assets and decrypted output. |
| Disk | Space for extracted DEX files and, when requested, jadx sources, maps, and the `.jadx` project. |
| Network | None for static extraction. Device workflows use `adb`; the package contains no network client. |
| External services | None. No API keys, accounts, or cloud services are used. |

### Optional workflows

| Capability | Requires | Notes |
| --- | --- | --- |
| Decompilation and annotation | `jadx` on `PATH` | `--jadx` produces sources, substitutes resolved literals, and writes a `.jadx` project. Extraction still succeeds if jadx is absent, with a warning. |
| Installed package pull | `adb` and access to the APK path | Production app directories normally require `su`/root. The tool tries `su -c cat` and then `adb pull`. |
| Runtime header capture | `adb`, root shell (`su`), arm64-v8a device, installed app, and `perf_event_paranoid` at `1` or lower | The device must run a protector core containing the expected ChaCha8 prologue. |
| Rebuilding the capture helper | Android NDK | The repository ships a prebuilt arm64 helper. The NDK is only needed after changing `capture.c` or if the helper is missing. |

## Installation

### Install directly from GitHub

The repository is hosted at [`github.com/karjok/dexunprotector`](https://github.com/karjok/dexunprotector). With uv, the CLI is installed into an isolated tool environment and exposed through uv's tool executable directory:

```bash
uv tool install "git+https://github.com/karjok/dexunprotector.git"
dexunprotector --selftest
```

With pip:

```bash
python -m pip install "git+https://github.com/karjok/dexunprotector.git"
dexunprotector --selftest
```

A successful self-test ends with:

```text
[+] ChaCha8 selftest passed
[+] Derivation selftest passed
```

If `uv` is not installed, see the [uv installation guide](https://docs.astral.sh/uv/). If uv reports that its tool directory is not on `PATH`, run `uv tool update-shell` and restart the shell. To update an existing tool installation, rerun the install command with `--force`.

### Install from a local checkout

```bash
git clone https://github.com/karjok/dexunprotector.git
cd dexunprotector
```

Install the CLI with uv, then verify it:

```bash
uv tool install .
dexunprotector --selftest
```

Or install the package with pip:

```bash
python -m pip install .
dexunprotector --selftest
```

The examples in this README use `dexunprotector` directly and assume the command is on `PATH`. The module can also be invoked as `python -m dexunprotector`.

### Optional analysis tools

- Install **jadx** and make sure `jadx` is on `PATH` before using `--jadx`.
- Install Android **platform-tools** and verify `adb devices` works before pulling installed packages or using runtime capture.
- The prebuilt capture helper is already present at `src/dexunprotector/runtime/arm64-v8a/capture`. It only needs to be rebuilt after source changes or when using a different NDK toolchain.

### Rebuilding the capture helper

The helper source is included in the repository. Build it with the Android NDK:

```bash
ANDROID_NDK_HOME=/path/to/android-ndk tools/build-capture.sh
```

If `ANDROID_NDK_HOME` is not set, the script checks `ANDROID_NDK_ROOT`, `$HOME/Android/Sdk/ndk/*`, and `/opt/android-ndk/*`. The output is written to `src/dexunprotector/runtime/arm64-v8a/capture`.

### Key database setup

No configuration is required for static extraction. The bundled `src/dexunprotector/keys.json` is intentionally empty. To use a custom key database, create a JSON file like [`keys.example.json`](keys.example.json) and pass it with `--keys`. A capture run writes results to the per-user database unless `--keys` is supplied.

## Usage

The examples below assume `dexunprotector` is installed and available on `PATH` (for example, via `uv tool install .` or `pip install .`).

### Extract an APK

```bash
dexunprotector app.apk -o out
```

With no key options, the run attempts automatic static derivation, then falls back to the key database. When at least one selected asset is found and header resolution does not abort (for example on a strict `--derive` miss), the plaintext `classes*.dex` shipped in the base APK are emitted as `public_*.dex`. If no header is available, the protected payload is not decrypted, any public DEX are the only code output, and a warning is recorded. If no selected assets are found, the run stops with `no large assets found` before public DEX collection. The default output root is `dexunprotector_out`; `-o` overrides it.

An abridged CLI report looks like this:

```text
Target  app.apk
  Container  assets/assets.dat @ 0x1f2a 9.3 MB
+-----------+----------+---------+---------+--------+--------------+---------------------+
| VIS       | KIND     | CLASSES | STRINGS |   SIZE | SHA-256      | FILE                |
+-----------+----------+---------+---------+--------+--------------+---------------------+
| decrypted | APP      |  12,762 |  59,146 | 9.3 MB | a1b2c3d4e5f6 | decrypted_app.dex   |
| public    | app2     |   1,204 |   3,821 | 1.1 MB | 0f1e2d3c4b5a | public_classes.dex  |
+-----------+----------+---------+---------+--------+--------------+---------------------+
────────────────────────────────────────────────────────────────
Summary  2 DEX · 1 target · 1.1s
Output   /home/user/out/app
```

Counts, sizes, hashes, visibility, kinds, and elapsed time vary by package. The summary counts emitted DEX files and targets, followed by elapsed time. Public DEX filenames use the layer prefix plus the original DEX stem (for example `public_classes.dex`); recovered DEX filenames use the layer prefix plus their classification (for example `decrypted_app.dex`, `decrypted_app2.dex`, `decrypted_classes1.dex`, or `decrypted_dex0.dex`). A numeric suffix is added only if a filename collides. Use the reported path or hash when you need a stable reference to a particular DEX.

For a quiet run that keeps the data table and summary:

```bash
dexunprotector app.apk -o out --quiet
```

Add `-v` to see all extraction warnings such as a failed static derivation, a missing key, or an individual frame that could not be decrypted. General warnings are hidden unless `-v` is used; the unprotected-APK marker warning is shown even without `-v` (but `-q` suppresses console warnings).

### Key resolution modes

Normal extraction resolves a header in this order:

1. **Explicit header** — `--header` skips container-header derivation and database lookup; string-profile derivation is still attempted unless `--no-derive` or explicit string headers are used.
2. **Offline derivation** — automatic by default, strict with `--derive`, or disabled with `--no-derive`.
3. **Key database** — the bundled database plus the per-user database, or only the file passed to `--keys`.
4. **Runtime capture** — only if `--runtime` is set, no key was found, and the target has DexProtector markers.
5. **Public DEX collection** — the plaintext `classes*.dex` shipped in the base APK are emitted as `public_*.dex` when selected assets were found and earlier resolution did not abort. If no header was found, these are the only code output and a warning is recorded.

Strict derivation is useful when verifying that a build can be handled by the generic native-core chain offline:

```bash
dexunprotector app.apk --derive -o out
```

A strict derivation miss is fatal and reports `no key: ...`; it does not fall through to the database.

To disable offline derivation and use the key database, with the same plaintext fallback:

```bash
dexunprotector app.apk --no-derive -o out
```

To use a known header:

```bash
dexunprotector app.apk --header "$HEADER" -o out
```

`$HEADER` must contain exactly 88 hex characters, representing a 32-byte key followed by a 12-byte nonce. To use a custom database:

```bash
dexunprotector app.apk --keys ./keys.json -o out
```

`--keys` reads only that file; it does not merge the bundled or per-user entries. See [Key database](#key-database) for the entry format and lookup rules.

### Split APKs and bundles

A split directory is searched recursively, and a bundle is expanded to its contained APKs:

```bash
dexunprotector splits/ -o out
dexunprotector app.xapk -o out
```

Supported bundle extensions are `.apks`, `.xapk`, and `.apkm`. All APKs in the set are scanned as one input. Assets are collected from every APK; the signing certificate and plaintext stub context are read from the base APK. Output is grouped under the base APK's file stem under the output root.

`.aab` files are not read directly. Convert them to an `.apks` set with bundletool first.

### Installed applications

A non-path argument that looks like an Android package name is pulled from the connected device:

```bash
dexunprotector com.example.app --serial "$SERIAL" -o out
```

The base and split APKs are stored under `<out>/_apk/<package>/` (or `dexunprotector_out/_apk/<package>/` by default), then scanned together. Reading app directories normally requires a root shell on production devices. With a single connected device, `--serial` can be omitted; with multiple devices, it is required.

### Runtime capture

`--capture` performs a dedicated capture run. It pulls the package, captures candidate headers, validates them against the pulled APK, saves the accepted key, and optionally extracts:

```bash
dexunprotector --capture com.example.app --serial "$SERIAL" -o out
```

Without `-o`, a capture run captures and saves the key but does not extract DEX. A captured header is saved only if it decrypts a DEX container in the target/pulled APK.

`--runtime` is the integrated form. A normal static extraction runs first, and runtime capture is attempted only if the result has no key and the target has DexProtector markers:

```bash
dexunprotector com.example.app --runtime --serial "$SERIAL" -o out
```

After a successful capture, the key is saved to `--keys` or the per-user database, and extraction is retried with that explicit header. `--capture-wait` controls how long the helper waits for the app/core (default 10000 ms), and `--capture-duration` controls how long it samples after finding the core (default 8000 ms). Use `-v` with `--capture` to print the helper log.

Runtime capture requires an arm64-v8a device with a root shell and `perf_event_paranoid` at `1` or lower. The helper finds the decryptor through the 16-byte `FUNC_PAT` prologue in [`src/dexunprotector/runtime/capture.c`](src/dexunprotector/runtime/capture.c). If a protector update changes that prologue, the helper reports `error no-pattern`; update `FUNC_PAT` and rebuild with [`tools/build-capture.sh`](tools/build-capture.sh).

### Analyze the output

`--jadx` decompiles every emitted DEX (public and decrypted) into a separate `jadx_<dex-stem>` directory, annotates the generated sources, and writes a jadx-gui project:

```bash
dexunprotector app.apk --jadx -o out
```

<p align="center">
  <img src="assets/decrypted-comparison-jadx.gif" width="100%" alt="Comparing the public and decrypted DEX in jadx-gui">
</p>

<p align="center"><sub>Public and decrypted DEX opened together in jadx-gui, with the recovered literals substituted at the call sites.</sub></p>

Annotation is automatic. A resolved literal becomes a real Java string with the original encrypted token and string ID in a trailing comment; an unresolved literal keeps its original code and gets an ID comment. Illustrative annotations:

```text
ProtectedApp.s("\uf7dd")   ->  "Hello, world" /* original: "\uf7dd"; id: <STR:F7DD> */
ProtectedApp.s("ⰲ\u0001")  ->  "Other text" /* original: "\u2c32\u0001"; id: <STR:2C32:0001> */
LibApp.a(5867, ...)        ->  LibApp.a(5867 /*HA*/, ...)
```

The class and method names are normally discovered from the plaintext stub. If discovery returns nothing, annotation falls back to generic `Protected*.s` and `Lib*.a`/`Lib*.i` patterns, so renamed stubs still work. The examples above reflect names used by known builds; a build may use different names.

The DEX-level call-site scan runs on every extraction when the stub patterns are discoverable. Its output is consolidated in the app output root:

| File | Columns | Source |
| --- | --- | --- |
| `strings.tsv` | `index`, `placeholder`, `plaintext`, `original`, `dex`, `caller`, `file`, `line` | DEX instruction scan, plus jadx source positions |
| `access.tsv` | `index`, `dex`, `caller`, `file`, `line` | DEX instruction scan, plus jadx source positions |

`plaintext` is filled for entries resolved by a static string profile (native string decoder, 17.x resource table, or classic `se.dat`) and empty otherwise. `file` and `line` are filled when jadx sources exist. The DEX files themselves are not modified by this stage. Hide-Access targets remain unresolved.

### Python API

```python
from dexunprotector import pull_package, unprotect, unprotect_all

report = unprotect("app.apk", out_dir="out")

if report.ok:
    print(report.key_source)
    for dex in report.dexes:
        print(dex.kind, dex.path, dex.classes, dex.strings)
else:
    print(report.error or report.warnings)

print(report.to_dict())

# Split directory or bundle: one report for the whole set.
for report in unprotect_all("app.apks", out_dir="out"):
    print(report.apk, len(report.dexes))

# Strict derivation and decompilation.
report = unprotect(
    "app.apk",
    out_dir="out",
    derive=True,
    jadx=True,
)

# Installed application.
paths = pull_package("com.example.app", serial="SERIAL", dest="out/_apk")
```

`unprotect()` accepts `header=`, `keys_path=`, `derive=`, `jadx=`, `max_ct=`, `verbose=`, `base_apk=`, `extra_apks=`, `table_header=`, `string_header=`, and `progress=`. `header` accepts a 44-byte `bytes` value or an 88-character hex string. `derive` accepts `True` for strict derivation, `False` to disable it, or `"auto"` (the default). `progress` is an optional callable that receives status strings. The function never prints; it returns a `Report` and records warnings in `report.warnings`. `report.error` is set for conditions such as no matching assets or a strict derivation miss.

`unprotect_all()` returns a list containing one `Report` for an APK or split set, or an empty list when no APK is found. It passes `base_apk` and `extra_apks` to `unprotect()` for split sets; these parameters are available on `unprotect()` for manual orchestration. `pull_package()` returns the local paths it pulled. When using the API for decompilation, pass `jadx=True`.

`capture()` is exported for scripted device capture and returns a `CaptureResult`; its `best` property selects the candidate that produced the most DEX frames. `save_keys()` merges captured keys into a database path.

`Report` exposes:

| Attribute | Meaning |
| --- | --- |
| `apk`, `out_dir` | Absolute input and output paths. |
| `assets` | Selected asset names mapped to byte sizes. |
| `key_source` | `derived`, `explicit`, or a database source such as `assets_sha256:<id>`. |
| `ok` | Whether at least one DEX was extracted. |
| `error` | Fatal error text, if any. |
| `containers` | `ContainerFile` entries with asset, offset, plaintext size, and SHA-256. |
| `dexes` | `DexFile` entries with visibility (`public`/`decrypted`), kind, path, class/string counts, size, SHA-256, first class, and `is_app`. |
| `warnings` | Non-fatal warnings, including derivation misses and undecryptable frames. |
| `maps` | Paths to `strings.tsv`, `access.tsv`, and the `.jadx` project when generated. |

### Exit status

| Code | Meaning |
| --- | --- |
| `0` | At least one target produced extracted DEX, a key-only capture succeeded, or the self-test passed. |
| `1` | No target produced DEX, a dedicated `--capture` failed, or the self-test failed. |
| `2` | Invalid command-line usage. |
| `130` | Interrupted by the user (Ctrl+C). |

For a batch of targets, the CLI exits `0` if any target produced DEX. Inspect the per-target tables and use `-v` when some targets are expected to fail.

## Configuration

### CLI options

| Option | Description | Default |
| --- | --- | --- |
| `apk ...` | One or more APK files, split directories, `.apks`/`.xapk`/`.apkm` bundles, or installed package names. | Required for extraction; not used with `--capture`, `--selftest`, or `--version` |
| `-o, --out DIR` | Root directory for extracted files. | `dexunprotector_out` |
| `--header HEX` | Explicit 44-byte header as 88 hex characters. Bypasses container-header derivation and the key database. | None |
| `--table-header HEX` | Explicit 44-byte resource-table header for the 17.x string layer. Requires `--string-header`; does not provide the container header. | None |
| `--string-header HEX` | Explicit 66-byte string-table header for the 17.x string layer. Requires `--table-header`; does not provide the container header. | None |
| `--derive` | Force strict offline derivation; a miss is fatal. | Off (automatic derivation is the default) |
| `--no-derive` | Disable offline derivation. | Off |
| `--keys PATH` | Read this key database instead of the bundled and per-user databases. Also used as the destination for captured keys. | Bundled + per-user databases |
| `--max-ct N` | Maximum ciphertext bytes read per container frame. | Unbounded |
| `--jadx` | Decompile every extracted DEX (public and decrypted), annotate resolved literals, and write a `<app>.jadx` project. | Off |
| `--capture PACKAGE` | Dedicated runtime capture; cannot be combined with positional targets, `--runtime`, `--header`, or derive flags. | None |
| `--runtime` | Attempt runtime capture on a key miss for a protected target. | Off |
| `--serial SERIAL` | `adb` device serial for pulls and capture. | `adb` default |
| `--capture-wait MS` | Milliseconds to wait for the app and protector core. | `10000` |
| `--capture-duration MS` | Milliseconds to sample after the core is found. | `8000` |
| `-v, --verbose` | Show extraction warnings and, with `--capture`, the helper log. | Off |
| `-q, --quiet` | Suppress the banner, status lines, details, and warnings. The data table, summary, and errors still print. | Off |
| `--no-banner` | Hide only the banner. | Off |
| `--no-color` | Disable ANSI colors. | Automatic |
| `--selftest` | Run the built-in ChaCha8 and derivation self-tests. | Off |
| `--version` | Print the version and exit. | n/a |

Mutually exclusive combinations are rejected: `--derive` with `--no-derive`, `--derive` with `--header`, `--capture` with `--runtime` or `--header`, `--capture` with derive flags, `--capture` with positional targets, and `--derive` with `--runtime`.

### Environment variables

| Variable | Used for | Default |
| --- | --- | --- |
| `NO_COLOR` | Disable ANSI colors when set to a non-empty value. | Unset |
| `XDG_DATA_HOME` | Linux user data root for the per-user key database. | `~/.local/share` |
| `APPDATA` | Windows data root for the per-user key database. | User home fallback |
| `ANDROID_NDK_HOME` | Android NDK used to build the capture helper. | Unset |
| `ANDROID_NDK_ROOT` | Fallback NDK location used by helper auto-build and the build script. | Unset |

Colors are disabled automatically when stdout is not a TTY or when a non-empty `NO_COLOR` is set. When the NDK variables are unset, the build script also checks `$HOME/Android/Sdk/ndk/*` and `/opt/android-ndk/*`.

### Key database

The per-user key database is stored at:

| Operating system | Path |
| --- | --- |
| Linux | `$XDG_DATA_HOME/dexunprotector/keys.json` or `~/.local/share/dexunprotector/keys.json` |
| macOS | `~/Library/Application Support/dexunprotector/keys.json` |
| Windows | `%APPDATA%\dexunprotector\keys.json` |

The bundled database is empty on purpose. A database file can be a top-level list or an object with a `keys` list:

```json
{
  "keys": [
    {
      "id": "example-build",
      "assets_sha256": "<sha256 of a container asset>",
      "cert_sha256": "<sha256 of the APK signer certificate>",
      "apk_sha256": "<sha256 of the APK>",
      "header": "<32-byte key + 12-byte nonce as 88 hex chars>"
    }
  ]
}
```

The `id` is a human-readable label. At least one fingerprint should be present, and an entry needs `header` unless it uses `poly_frames`. Matching uses the available fingerprints in this order:

1. **Asset SHA-256** — any selected asset from any APK in the set.
2. **Signer certificate SHA-256** — the DER certificate taken from the APK Signing Block (v2/v3).
3. **APK SHA-256** — the base APK.

For a split set, asset matches consider every selected asset, while the certificate and APK hashes refer to the base APK. An APK with only a v1 signature will not expose a certificate for matching, but asset and APK hashes still work.

An entry may provide an advanced `poly_frames` list instead of a single `header`. Each frame supplies `offset`, `length`, and an 88-hex-character `header`, with optional `asset` or `asset_sha256` selection. This is an explicit mapping for ChaCha20-Poly1305 sealed frames and is not generated by runtime capture.

Capture persists entries to the selected database and skips an entry with the same header and asset digest. The `header` is decryption key material: do not commit a populated key database, share captured headers, or place secrets in a public repository. `--keys` replaces both the bundled and per-user databases; it does not merge them. Apart from the key database and the environment variables above, there is no project configuration file.

## Practical examples

### Recover string literals

For builds carrying a recognized native core, static extraction decrypts the string table automatically and fills the `plaintext` column of `strings.tsv`; `--jadx` also substitutes the literals into the Java sources. This covers the native string decoder, the 17.x resource-table layout, and the classic `se.dat` table. For another compatible 17.x build whose two PRF headers are known, supply them explicitly. The container header still comes from `--derive`, `--header`, or the key database:

```bash
dexunprotector app.apk -o out \
  --table-header <88 hex chars> \
  --string-header <132 hex chars>
```

`strings.tsv` columns are `index`, `placeholder`, `plaintext`, `original`, `dex`, `caller`, `file`, and `line`. `original` is the encrypted token as written in the DEX/Java source. Control characters in `plaintext` are escaped, so the file is valid UTF-8. A build with a different table layout or cipher is not handled by the header override alone.

### Triage an APK without a key

Use `--no-derive` when you want to skip offline derivation before investing in key acquisition (it still consults the key database):

```bash
dexunprotector sample.apk --no-derive -v -o triage
```

When no database entry matches and at least one selected asset is found, plaintext `classes*.dex` files are emitted as `public_*.dex` and the warning `no key for this APK; protected container not decrypted` explains the limit. If the APK also lacks DexProtector markers, the warning `no DexProtector artifacts found; APK is not protected by DexProtector` is shown even without `-v` (unless `-q` suppresses console warnings). If no candidate assets are found, the run reports `no large assets found` before public DEX collection. This is a safe first pass: it never launches the app.

### Verify that a build is supported offline

Strict derivation is a useful compatibility check:

```bash
dexunprotector sample.apk --derive -v -o verified
```

Success means the native chain derived a usable container header using only the APK bytes; the string profile is derived separately and, if unavailable, is reported as a warning rather than a header error. A header failure reports `no key: ...`; it does not silently fall back to other sources. The extracted DEX and `strings.tsv`/`access.tsv` maps, when present, land under `verified/<base-stem>/`.

### Analyze a split bundle with jadx

For an XAPK or APKS set where protected assets live in a split and the certificate/stub context is in the base:

```bash
dexunprotector app.xapk --jadx -o analysis
```

Assets from all APKs are merged for key lookup and extraction. The command produces public and decrypted DEX, jadx sources with resolved literals where available, and `analysis/<base-stem>/strings.tsv`, `access.tsv`, and `<base-stem>.jadx`. The maps can then be correlated with the call sites; Hide-Access calls remain indices, and string literals remain indexed when string derivation fails for an unhandled layout.

### Capture from a rooted test device

For an installed app that cannot be derived statically:

```bash
dexunprotector com.example.app --runtime --serial "$SERIAL" -v -o live
```

The static attempt runs first. Only after a key miss, and only if the target has DexProtector markers, does the tool capture a header, validate it against the target/pulled APK, save it to the per-user database, and retry extraction. Use a dedicated standalone capture when you want the key without extraction:

```bash
dexunprotector --capture com.example.app --serial "$SERIAL"
```

## Troubleshooting

### Extraction and keys

| Symptom | Cause | Solution |
| --- | --- | --- |
| `no key for this APK; protected container not decrypted` | No explicit header, native derivation failed, and no key database entry matched. | Run with `-v` to confirm, then provide `--header`, add a key database entry, or use `--runtime` on an authorized rooted device. |
| `no DexProtector artifacts found; APK is not protected by DexProtector` | The APK set has no `libdexprotector.so` and no known protected asset markers. | This is an unprotected APK; when selected assets are present, the tool emits its plaintext `classes*.dex` as `public_*.dex` and skips protected-container recovery. |
| `no key: no derivation profile for this APK` | `--derive` was requested but the generic native derivation failed for this APK. | Remove `--derive` to allow the key database and public DEX output, supply a header/database entry, or inspect `-v` for the native discovery failure. |
| `no large assets found` | No `assets/` entry is at least 1 MiB and no `.dat`, `.bin`, or `.mp3` entry exists anywhere in the APK set. | Verify the target is an APK and inspect its ZIP entries. Files under `assets/` below 1 MiB without one of those extensions, and files outside `assets/` without one of those extensions, are outside the scan rules. |
| `no DEX found in the container` | The header does not belong to this build, the frame encoding is unsupported, or the asset is damaged. | Verify the header, try another key database entry, and run with `-v` to inspect per-frame warnings. |
| `no protected container DEX found; extracted public classes*.dex` | The app has no decryptable protected container or no key was available, but plaintext DEX entries exist. | If the app is expected to be protected, acquire a key. Otherwise this is the expected output. |
| `jadx not found` | `jadx` is not installed or not on `PATH`. | Install jadx and rerun; the DEX files were still extracted. |
| Header parse error, such as `header must be 44 bytes (88 hex chars)` | The `--header` value is not exactly 44 bytes or is not valid hex. | Pass exactly 88 hex characters: a 32-byte key followed by a 12-byte nonce. |

### Device and capture

| Symptom | Cause | Solution |
| --- | --- | --- |
| `adb not found` | Android platform-tools are missing or not on `PATH`. | Install platform-tools and verify `adb devices`. |
| `multiple adb devices connected; pass serial=` | More than one device is connected. | Pass `--serial SERIAL`. |
| `runtime capture currently supports arm64 devices only` | The selected device reports a non-arm64 ABI. | Use an arm64-v8a device. |
| `perf_event_open failed` | The process lacks permission for hardware breakpoints. | Run with root and set `kernel.perf_event_paranoid` to `1` or lower on the device. |
| `runtime capture requires a root shell (su)` / `Permission denied` | `su` is unavailable or denied. | Use a rooted device/test build with a working root shell. |
| `ChaCha8 prologue not found in the live core` / `error no-pattern` | The protector core changed, or the expected 16-byte `FUNC_PAT` no longer matches. | Update `FUNC_PAT` in `src/dexunprotector/runtime/capture.c` and rebuild with `tools/build-capture.sh`. |
| `no valid container header captured` | No candidate decrypted a DEX container in the target/pulled APK, or the app protects only strings/integrity. | Increase `--capture-wait`/`--capture-duration`, verify the app has a protected DEX container, and inspect the helper log with `-v`. |
| `package not installed: <package>` / `<package> is not installed on the device` | The package is not installed under the selected device/user. | Install the app or pass an APK path instead. |
| `capture helper is missing and Android NDK was not found` | The prebuilt helper is absent and no NDK is available for auto-build. | Restore the prebuilt helper or install the NDK and set `ANDROID_NDK_HOME`. |

### Build and compatibility

| Symptom | Cause | Solution |
| --- | --- | --- |
| A new DexProtector build produces no key | The native stage patterns changed or the build uses a new core family, and the capture pattern is build-specific. | Extend generic discovery in `native_chain.py`, use a known header/key database entry, or update the capture pattern after analyzing the new core. |
| `aarch64 clang not found in Android NDK` | The NDK installation is incomplete or the host toolchain directory is missing. | Install a complete NDK that includes `toolchains/llvm/prebuilt`. |
| Java sources contain only placeholders | The jadx sources were not generated, the native string profile was not derived, or the discovered class/method names do not match the call sites. | Confirm jadx is on `PATH`; rerun with `--jadx`; check the `plaintext` column in `strings.tsv` and the descriptors returned by `dexunprotector.stub.find_descriptors()`. |
| `plaintext` column is empty and Java strings keep their IDs | The container header was recovered, but the native string handler was not derived or the build uses an unhandled table layout. A runtime/header capture only unlocks the DEX container; it does not derive the string table key. | Inspect `-v` output and `NativeDerivation.info`; extend generic string-handler discovery, supply `--table-header`/`--string-header` for a compatible 17.x table, or capture the string decryptor separately. Run with `-v` to confirm the `no static string profile` warning. |

## Development and testing

### Local setup

```bash
uv sync
uv run pytest
uv build
```

`uv sync` installs the `dev` group, `pytest` runs the suite, and `uv build` produces the sdist and wheel in `dist/`. To run the CLI self-test from a development checkout, install the CLI with `uv tool install .` and run `dexunprotector --selftest`.

The tests are offline and use synthetic APK/ZIP files, known ChaCha8 and derivation vectors, and stubbed extraction flows. They do not require a protected APK, a device, or network access. One test checks that the prebuilt capture helper is present and reasonably sized, so do not delete `src/dexunprotector/runtime/arm64-v8a/capture` when running the suite.

### Test coverage areas

- ChaCha8 keystream vectors and round-trip behavior.
- Container zstd framing with and without a size prefix, plus Poly1305 frame round-trip.
- Key database loading, merging, and deduplication.
- Bundle expansion, recursive split discovery, and base APK selection.
- Static-first behavior, strict derivation errors, and split-set merging.
- Derivation vectors and Java-key reproduction.
- Static string-table framing, per-call decryption, and byte shuffle.
- Classic `se.dat` table parsing, AES-128-CTR decryption, and modified UTF-8 handling.
- Synthetic native helper tests: AEAD payloads without a zero block, Dalvik static byte-array execution, and native PRF helpers.
- Protector marker probing and unprotected-APK warning visibility.
- jadx source annotation and generic class/method patterns.
- CLI package detection and UI formatting.

### Capture helper development

The helper source is `src/dexunprotector/runtime/capture.c`. After changing it, rebuild the binary and re-run the tests:

```bash
ANDROID_NDK_HOME=/path/to/android-ndk tools/build-capture.sh
uv run pytest
```

If the helper is missing at runtime and the NDK is available, `runtime.py` also attempts to compile it automatically. The pattern used to find the decryptor is `FUNC_PAT` in `capture.c`; the Python side does not need changes when only that pattern changes.

### Code and debugging conventions

- Keep the package compatible with Python 3.10 and the dependencies already declared in `pyproject.toml`.
- Extraction is static-first: runtime capture must remain opt-in, and a normal run must not launch the app.
- Use `-v` to inspect warnings, and use the Python API's `report.to_dict()` when you need the full result structure without console formatting.
- No linter or formatter configuration is present in this checkout. Follow the existing style and keep changes scoped to the relevant module or test area.
- Add a known-answer or synthetic frame test for any change to container parsing, DEX repair, or derivation primitives.

## Contributing

This repository does not currently include a `CONTRIBUTING.md` or a CI workflow. The following is the proposed contribution workflow rather than an already-enforced policy.

### Reporting bugs

Include:

- The `dexunprotector --version` output.
- Host OS, Python version, and whether the package was installed with `uv` or pip.
- The exact command used, including key-mode flags.
- The full error and the relevant `-v` output.
- Whether the target is an APK, split set, bundle, or installed package, and whether static derivation, the key database, or runtime capture was involved.

Do not attach proprietary APKs, extracted DEX files, captured headers, key databases, or helper logs containing sensitive paths. Reproduce the issue with a synthetic or authorized sample whenever possible.

### Proposing features

Describe the build or container variant involved, the observed behavior, and the expected result. For a changed native stage or capture pattern, include the relevant artifact structure and a minimal test vector where it is safe to share it. Avoid feature requests that depend on running untrusted apps outside the documented, authorized workflow.

### Submitting changes

- Fork the repository and work on a short topic branch, for example `fix/key-db-lookup` or `feat/new-container-frame`.
- Keep commits focused and use an imperative subject line. Conventional Commits are acceptable but not required.
- Add or update tests for behavior changes and update this README when a command, option, or limitation changes.
- Keep the CLI's default behavior static-first and preserve the existing error messages when possible; scripts and troubleshooting documentation rely on them.
- Extend generic discovery in `native_chain.py` (stage patterns, dispatcher features, native string handlers, Dalvik mixer shapes) rather than adding per-build constants; keep compatibility test vectors in `derive_profile.py` separate from the extraction path. Add synthetic neutral tests and keep class/method discovery generic in `stub.py` rather than hardcoding target names in extractors.
- Do not commit APKs, extracted DEX, key databases, captured headers, or generated output. The repository's `.gitignore` excludes common output paths, but verify before committing.

## License

This project is licensed under the [GNU General Public License v3.0 or later](https://www.gnu.org/licenses/gpl-3.0.html) (GPL-3.0-or-later). See [`LICENSE`](LICENSE) for the full text.

## Acknowledgements

- [PyCryptodome](https://www.pycryptodome.org/) provides AES, ChaCha20, and ChaCha20-Poly1305 primitives.
- [zstandard](https://github.com/indygreg/python-zstandard) provides zstd decompression.
- [Capstone](https://www.capstone-engine.org/) provides ARM64 disassembly for native-core discovery.
- [Unicorn](https://www.unicorn-engine.org/) provides ARM64 emulation for the unpacked inner core.
- [jadx](https://github.com/skylot/jadx) provides Java decompilation for the optional analysis stages.
- Android platform-tools and the Android NDK support device pulls, runtime capture, and helper builds.
- Romain Thomas's public write-up, [A Glimpse Into DexProtector](https://www.romainthomas.fr/post/26-01-dexprotector/), provides background on DexProtector's loader and container design.
- The prebuilt capture helper is compiled from the included `src/dexunprotector/runtime/capture.c` source.

DexProtector is a commercial product of Licel. This project is independent and is not affiliated with, endorsed by, or sponsored by Licel.
