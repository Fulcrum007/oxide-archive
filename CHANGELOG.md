# Changelog

All notable changes to Oxide Archive are documented here.

## [2.2.0] - 2026-12-21

### Added

- Portable TAR archive support for reading and writing:
  `.tar`, `.tar.gz` / `.tgz`, `.tar.xz` / `.txz`, and `.tar.zst` / `.tzst`.
- TAR listing, integrity testing, selective extraction, and permission/mtime
  preservation.
- CLI format overrides for all TAR variants.
- Multi-part archive extension handling when rewriting output filenames.

## [2.1.0] - 2026-12-21

### Added

- Read-only `.rar` support (list, test, extract) using the statically linked
  UnRAR library.
- AES-256 encryption support when creating `.zip` archives.
- Application icon (PNG, multi-resolution ICO, Windows executable resource,
  runtime window/taskbar icon).
- In-app **Help** and **About** dialogs.
- Comprehensive README, third-party notices, contribution and security guides.
- Unit/integration test coverage for archive formats, recovery, encryption,
  path safety, and RAR handling.

### Fixed

- Extraction no longer hangs on corrupted multi-block `.oxz` archives.
- Corrected date formatting for archive listings.
- Selective extraction from solid `.7z` archives now keeps the decoder
  aligned.
- Empty file selections no longer extract the entire archive.
- SFX trailer geometry is validated before repair.
- Windows registry handles are closed with `RegCloseKey`.
- CLI errors are reported with a non-zero exit code instead of failing
  silently.
- Archive password can be re-entered from the archive browser when an
  operation clears it.
- Opening a new archive resets folder navigation.

### Changed

- Project license: Apache-2.0.
- Hardened `.oxz` manifest validation and duplicate archive-path handling.
- Improved Windows reserved-device-name detection.
- ZIP/7z/RAR metadata and encryption status reporting.
- CLI warnings for unsupported option/format combinations.

## [2.0.0]

Initial multi-format release with `.oxz`, `.zip`, and `.7z` support,
self-healing recovery, SFX/volume splitting, encrypted archives, and a desktop
GUI plus CLI.
