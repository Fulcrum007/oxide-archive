<div align="center">

<img src="assets/icon.png" width="128" height="128" alt="Oxide Archive icon" />

# Oxide Archive

**Multi-format archive manager & self-healing backup engine**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Platform: Windows | Linux](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey.svg)](#building-from-source)
[![Rust: 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org/)

**Author:** Fulcrum007

</div>

---

Oxide Archive is a desktop and command-line archiver built for people who want
ordinary archive interoperability **and** serious backup integrity in the same
tool. It reads and writes `.zip`, `.7z`, and the native self-healing `.oxz`
format, creates and extracts portable `.tar`, `.tar.gz`, `.tar.xz`, and
`.tar.zst` archives, and can list, test, and extract `.rar` archives through
the built-in UnRAR library.

It combines a clean egui desktop interface with a headless CLI, hardware-aware
I/O tuning, BLAKE3 verification, authenticated encryption, and Reed-Solomon
recovery records.

![Oxide Archive desktop interface](assets/screenshot.png)

## Why Oxide Archive?

- **One tool, multiple formats.** Create standard `.zip`, `.7z`, and `.tar*`
  archives for interoperability, or use `.oxz` when integrity and
  recoverability matter.
- **Self-healing backups.** `.oxz` archives can carry Cauchy GF(2^8)
  Reed-Solomon parity shards and can be repaired from damaged 64 KiB shards.
- **Security by default.** `.oxz` uses ChaCha20-BLAKE3 authenticated encryption;
  `.zip` and `.7z` support AES-256 password protection.
- **Fast and native.** Solid super-blocks, Zstd/LZMA2 codec racing, BCJ/Delta
  filters, parallel compression/extraction, and a hardware-aware I/O profile.
- **Desktop + CLI.** Use the GUI when you want to browse and drag-and-drop, or
  automate work with the `oxide-archive` command.

## Feature Matrix

| Capability | `.oxz` | `.zip` | `.7z` | `.tar*` | `.rar` |
| --- | :---: | :---: | :---: | :---: | :---: |
| Create archive | Yes | Yes | Yes | Yes | No |
| Extract / list / test | Yes | Yes | Yes | Yes | Yes |
| Password encryption | Yes | Yes | Yes | No | Extract only |
| Integrity verification | BLAKE3 | CRC32 | CRC | TAR/stream checks | CRC / UnRAR test |
| Split volumes / SFX | Yes | No | No | No | No |
| Reed-Solomon repair | Yes | No | No | No | No |
| Solid compression | Yes | No | Yes (read) | No | Yes (read) |

## Highlights

### Native `.oxz` container

- Solid Zstd/LZMA2 compression with BCJ x86 and Delta8 pre-filters.
- 64 KiB dictionary carry-over across solid blocks.
- BLAKE3 256-bit hashes on files, blocks, manifest, and recovery shards.
- ChaCha20-BLAKE3 authenticated encryption with a salted, iterated BLAKE3 KDF.
- Interleaved Cauchy GF(2^8) Reed-Solomon recovery records (0/3/5/10% parity).
- Splittable volumes (`.oxz.001`, `.oxz.002`, ...) and self-extracting `.exe`
  containers with a clean-stub fallback for large archives.

### Standard formats

- **ZIP:** ZIP64 read/write, Deflate/Store compression, AES-256 encryption.
- **7-Zip:** LZMA2 read/write, AES-256 encrypted archives.
- **TAR family:** uncompressed `.tar`, Gzip `.tar.gz`/`.tgz`, XZ
  `.tar.xz`/`.txz`, and Zstandard `.tar.zst`/`.tzst` read/write.
- **RAR:** read-only listing, integrity testing, and extraction powered by the
  built-in UnRAR library. RAR creation is intentionally not supported.

### Desktop and CLI

- Drag & drop, file/folder staging, batch selection, and archive-tree browsing.
- Real-time throughput graph, ETA, file/block counters, and taskbar progress on
  Windows.
- Windows Explorer right-click context menu registration.
- Dark and light themes.
- In-app Help and About dialogs.

## Installation

### Pre-built release

Download the release for your platform from the GitHub Releases page (once
published) and run `oxide-archive.exe` (Windows) or `oxide-archive` (Linux).

### Building from source

Requirements:

- Rust **1.85 or newer**
- A C++ toolchain for the statically linked UnRAR source:
  - Windows: Visual Studio Build Tools / MSVC
  - Linux: Clang or GCC
- Optional: Windows SDK `rc.exe` for embedding the `.ico` into the executable
- Optional: Python 3 + Pillow to regenerate the icon

```powershell
cargo build --release
```

The release binary is written to `target/release/oxide-archive.exe` on Windows
or `target/release/oxide-archive` on Linux.

If `rc.exe` is unavailable, the build still succeeds; the executable icon is
skipped, but the runtime window/taskbar icon is loaded from
`assets/icon.png`.

## Quick Start

### GUI

1. Launch `oxide-archive.exe`.
2. **Pack:** add files or folders, choose a format, compression preset, and
   optional password, then click **PACK**.
3. **Open / Extract:** use **Open Archive**, drag & drop an archive, or pass a
   path on the command line. Select files, choose a destination, and extract.
4. **Verify / Repair:** use **Test Integrity**, and use **Repair .oxz** for a
   damaged `.oxz` archive.
5. Open **Help** or **About** from the top ribbon for shortcuts and license
   information.

### CLI

```powershell
# Create a high-integrity backup
oxide-archive a backup.oxz .\src .\assets -m=ultra -r=5 -p=SecretPass

# Create a standard ZIP
oxide-archive a release.zip .\dist -m=balanced -p=SecretPass

# Create portable TAR archives
oxide-archive a source.tar.gz .\src -m=balanced
oxide-archive a source.tar.xz .\src -m=ultra
oxide-archive a source.tar.zst .\src -m=balanced

# Extract, list, test, repair
oxide-archive x backup.oxz -o=.\output -p=SecretPass
oxide-archive l backup.oxz
oxide-archive t backup.oxz
oxide-archive r damaged.oxz

# Read-only RAR support
oxide-archive x backup.rar -o=.\output -p=SecretPass
```

Run `oxide-archive --help` for the complete CLI reference.

## Command-Line Reference

### Commands

| Command | Description |
| --- | --- |
| `a` | Add files/folders to a new archive |
| `x` | Extract files from an archive |
| `l` | List archive contents and metadata |
| `t` | Test archive integrity |
| `r` | Repair a damaged `.oxz` archive |
| `--install-context-menu` | Register Windows Explorer context-menu entries |
| `--uninstall-context-menu` | Remove Windows Explorer context-menu entries |
| `--help`, `-h` | Show help |
| `--version`, `-v` | Show version information |

### Compression options (`a`)

| Option | Values | Default |
| --- | --- | --- |
| `-p=<password>` | Password string | none |
| `-m=<preset>` | `store`, `fast`, `balanced`, `ultra` | `ultra` |
| `-f=<format>` | `oxz`, `zip`, `7z`, `tar`, `tar.gz`/`tgz`, `tar.xz`/`txz`, `tar.zst`/`tzst` | auto from extension |
| `-s=<split>` | `100m`, `700m`, `4g`, `sfx` | single file |
| `-r=<percentage>` | `0`, `3`, `5`, `10` | `5` for `.oxz` |

`-s` and `-r` apply to `.oxz` only. RAR files are read-only. TAR archives do
not support password encryption.

### Extraction options (`x`, `t`, `l`, `r`)

| Option | Description |
| --- | --- |
| `-o=<folder>` | Output directory for extraction |
| `-p=<password>` | Password for decryption |

Extra positional arguments after the archive act as archived-path filters:

```powershell
oxide-archive x backup.oxz docs/readme.md -o=.\output
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Error, cancellation, or integrity failure |

## Archive Format Details

### `.oxz`

`.oxz` is Oxide Archive's native container. It provides:

- Streaming solid super-blocks with configurable sizes (2/4/8 MiB).
- Zstd and LZMA2 codec racing, with deterministic BLAKE3 verification during
  compression.
- Optional dictionary carry between blocks for better cross-file compression.
- BLAKE3 per-file and per-block integrity checks.
- Optional authenticated encryption with ChaCha20 and a keyed BLAKE3 MAC.
- Optional Cauchy Reed-Solomon recovery records for repairing corrupted
  shards.
- Volume splitting and self-extracting executables.

### `.zip` and `.7z`

Use these when interoperability is the priority. Oxide Archive can create and
extract both formats, including password-protected archives using AES-256.

### `.tar`, `.tar.gz`, `.tar.xz`, `.tar.zst`

Portable POSIX TAR archives are supported for reading and writing. Oxide
Archive preserves file permissions and modification times where the host
filesystem permits:

- `.tar` — uncompressed POSIX TAR.
- `.tar.gz` / `.tgz` — Gzip-compressed TAR.
- `.tar.xz` / `.txz` — XZ-compressed TAR.
- `.tar.zst` / `.tzst` — Zstandard-compressed TAR.

TAR archives have no native password encryption, split-volume, or recovery
features.

### `.rar`

RAR support is **read-only**. Oxide Archive can list, test, and extract RAR
archives, including password-protected and header-encrypted archives, using
the statically linked UnRAR library. It cannot create `.rar` files.

## Security Notes

- Archive paths are validated before extraction to block path traversal,
  absolute paths, Windows reserved device names, trailing dots/spaces, and
  alternate data streams.
- Password fields are zeroized when an operation completes or is cancelled.
- `.oxz` encryption is authenticated; `.zip` and `.7z` use standard AES-256
  encryption where supported by their formats.
- Integrity tests verify file hashes/CRCs without writing extracted data to
  disk.
- RAR extraction remains subject to RARLAB's UnRAR security model; see
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## RAR Support and Third-Party Licenses

Oxide Archive links the UnRAR implementation through the `unrar-ng` crate to
provide RAR listing, testing, and extraction. UnRAR is distributed under
RARLAB's UnRAR license and is not covered by Oxide Archive's Apache-2.0
license.
The full UnRAR license text and other third-party notices are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Oxide Archive does not create RAR archives or implement the RAR compression
algorithm.

## Testing

```powershell
cargo test --release
```

The test suite covers:

- Path sanitization and Windows device-name rejection.
- ChaCha20 stream and offset-slice consistency.
- BCJ/Delta transform round-trips.
- GF(2^8) arithmetic and recovery repair.
- BLAKE3/timestamp formatting.
- Empty-selection semantics.
- Multi-block `.oxz` round-trips with dictionary carry.
- AES-256 encrypted `.zip` round-trips.
- Solid `.7z` selective extraction.
- RAR listing, extraction, encryption, header encryption, and read-only
  enforcement.

RAR fixture tests require WinRAR's `Rar.exe` to create test archives and are
skipped when it is not installed; the RAR extraction backend is always linked
into the application.

## Project Structure

```text
.
├── assets/
│   ├── generate_icon.py
│   ├── icon.ico
│   ├── icon.png
│   └── screenshot.png
├── src/
│   └── main.rs
├── build.rs
├── Cargo.toml
├── Cargo.lock
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── THIRD_PARTY_NOTICES.md
├── NOTICE
└── LICENSE
```

## Known Limitations

- `.rar` creation is not supported.
- TAR archives do not support password encryption, volume splitting, or
  Reed-Solomon repair.
- `.oxz` is the only format with built-in Reed-Solomon repair and volume
  splitting.
- Native file-picker integration is Windows-focused; the CLI is the most
  portable interface.
- RAR compression is proprietary; UnRAR is used only for extraction.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for build
instructions, coding expectations, and pull-request guidance.

For security issues, please follow [SECURITY.md](SECURITY.md) instead of
opening a public issue.

## License

Oxide Archive is licensed under the **Apache License 2.0** (`Apache-2.0`).
Copyright (C) 2026 Fulcrum007. See [LICENSE](LICENSE) for the full license
text and [NOTICE](NOTICE) for attribution details.

Third-party components, including UnRAR, remain under their own licenses. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Author

**Fulcrum007**

Built with Rust, egui/eframe, BLAKE3, Zstandard, LZMA2, ZIP, 7-Zip, UnRAR,
tar, gzip, and XZ.
