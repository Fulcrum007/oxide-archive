# Contributing to Oxide Archive

Thanks for considering a contribution.

## Development setup

1. Install Rust 1.85 or newer.
2. Install a C++ toolchain (MSVC Build Tools on Windows, Clang/GCC on Linux)
   because the RAR backend compiles the bundled UnRAR C++ sources.
3. Build and test:

```powershell
cargo build --release
cargo test --release
```

## Pull requests

- Keep changes focused and include tests for behaviour changes.
- Run `cargo test --release` before opening a pull request.
- Update `README.md` and `CHANGELOG.md` when adding user-facing features.
- Preserve the existing security properties around archive path validation,
  password zeroization, and integrity checks.
- Do not add RAR creation support; the RAR backend is intentionally read-only
  for licensing and scope reasons.

## Reporting bugs

Please include:

- Oxide Archive version (`oxide-archive --version`)
- Operating system and architecture
- Archive format involved
- Steps to reproduce
- Relevant error text

For security vulnerabilities, follow [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the
project's Apache-2.0 license. Third-party components retain their own
licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
