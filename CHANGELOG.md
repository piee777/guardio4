# Changelog

All notable changes to `guardio4` are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Project renamed from `memory_guard` to `guardio4`, including the `guardio4_macros`
  companion crate, benchmark/fuzz targets, documentation, and repository URLs.
  Existing source and documentation references now use the new name.

## [1.5.0] - 2026-11-29

### Added

- `#[protected]` structs now expose `with_secret_view()` and `backend()`.
- Public release of `guardio4` and `guardio4_macros` on crates.io.
- `CHANGELOG.md`, MSRV declaration, and a documented stability policy.

### Changed

- Version aligned to `1.5.0` across both crates.
- Internal modules are exposed only through the doc-hidden `_internal` namespace;
  the supported public API is the top-level re-exports.
- README status updated from research preview to public release, with the
  documented threat-model limitations retained.

### Fixed

- Test hooks are now gated so the default build contains no reconstructed-key
  instrumentation.
- Interleaving purge tests moved to an isolated integration-test binary, removing
  flaky cross-test interference under `--features test-hooks`.
- Rustfmt and stale test-count documentation.

### Known limitations

This release is a defense-in-depth userspace obfuscation library, not a certified
security boundary. See `README.md` section 1 and `docs/THREAT_MODEL.md` for the
full list of non-goals and bypasses.
