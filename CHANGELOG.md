# Changelog

All notable changes to `zstd-reflate` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-18

### Added

- `reflate` and `reflate_with` make corrections. `inflate` rebuilds zstd frames exactly.
- Rust predictors follow libzstd 1.5.4 and 1.5.7 at levels 3–22 for streams, workers
  and single calls. They reproduce double fast, greedy, lazy and optimal parsing,
  block splitting and entropy coding.
- `Codec` runs `zstd-codec`.
- `profile` reads the predictor and `candidates` ranks profiles. For diagnostics, use
  the hidden helpers `explain`, `compare` and `predict`.

[0.1.0]: https://github.com/wallix/zstd-reflate/releases/tag/v0.1.0
