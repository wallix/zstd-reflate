//! Use the linked C library to generate reference frames for native predictor tests.

use std::io::Write;

/// Input is fed in pieces of this size: fed whole, libzstd would learn the size.
const FEED: usize = 64 << 10;

/// Stream `content` at `level` on one thread or with one worker. Omit the size pledge.
pub fn encode(level: i32, workers: bool, content: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut e = zstd::stream::write::Encoder::new(Vec::new(), level)?;
    if workers {
        e.multithread(1)?;
    }
    for piece in content.chunks(FEED) {
        e.write_all(piece)?;
    }
    e.finish()
}
