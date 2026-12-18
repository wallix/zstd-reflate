# zstd-reflate

A small edit can change enough compressed bytes to hide shared chunks. With
`zstd-reflate`, a chunk store can deduplicate the decoded content and keep
corrections per frame. Together they reproduce each Zstandard frame byte for byte,
much like [preflate](https://github.com/microsoft/preflate-rs) for DEFLATE.

## Round trip

Pass one frame and its exact decoded bytes to `reflate`. This example uses the crate's
`zstd-codec` dependency to write the frame.

```rust
use zstd_codec::{Encoder, Level};
use zstd_reflate::{inflate, reflate, Error};

fn main() -> Result<(), Error> {
    let content = b"shared content\n".repeat(4096);
    let mut frame = Vec::new();
    Encoder::new(Level::Fast).compress_unsized(&content, &mut frame);

    let corrections = reflate(&frame, &content)?;
    let mut back = Vec::new();
    inflate(&corrections, &content, &mut back)?;
    assert_eq!(back, frame);
    Ok(())
}
```

Split concatenated frames first. `reflate` rejects skippable frames and frames with a
dictionary ID field. It also fails if it finds no predictor or rebuilds different bytes.
Keep the original frame on error.

## Predictors

`reflate` predicts block boundaries, matches and entropy tables from the content.
It stores the predictor profile, frame header and differences in the corrections.
If the predictor misses often, the corrections can exceed the frame size.

The crate uses pure Rust, forbids `unsafe` code and needs no C library or toolchain. Tests link libzstd.

- `Native` predicts how libzstd 1.5.4 (Debian 12) and 1.5.7 (Debian 13) split blocks,
  find matches and encode literals and sequences. It also covers choices that 1.6.0
  shares with 1.5.7.
- `Codec` runs [zstd-codec](https://github.com/wallix/zstd) at `FastDecode`, `Fast`,
  `Better`, `Best`, `Strong` or `Max`.

`Native` ports every libzstd parser except `fast`. It includes double fast, greedy,
lazy, lazy2, btlazy2 and the optimal parsers, with hash chain, row and binary tree
match finders. That covers levels 3–22, and level 2 when the frame declares more than
128 KiB and at most 256 KiB of content.

`Feed` tells `Native` whether libzstd streamed the input to one thread or to workers,
or received it whole in one `ZSTD_compress` call. The input mode decides where libzstd
cuts blocks and whether its buffer wraps.

Frames from level 1, other `fast` levels or other encoders fall back to the best-scoring
predictor, and every choice it misses adds to the corrections.
`candidates` ranks profiles on a content prefix. To force a profile, call `reflate_with`
and compare the output of `inflate` with the frame before discarding it.

## Storage and compatibility

Keep the exact content and a compatible build. `profile` reads the predictor from
corrections. `inflate` needs identical predictions, so the crate pins `zstd-codec` to
0.11.5. `inflate` accepts only format version 1 and at most 1 GiB of decoded corrections.
Verify stored data independently.

## Measurements

Exact predictions cost 30–45 bytes of corrections, 42–44 per sample below. Choosing a
predictor took under 2 s. Rebuilding took about as long as encoding at the original level.

- Debian 12 packages' `data.tar.zst` members at level 19
- Debian 13 `dpkg-deb` packages at levels 3 and 19
- A 1.2 GiB disk image compressed with `zstd -3`

## License

Apache-2.0. The crate ports parts of [Zstandard](https://github.com/facebook/zstd)
under its BSD license. See [NOTICE](NOTICE).
