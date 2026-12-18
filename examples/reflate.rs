//! Measure corrections and check each frame's round trip with
//! `cargo run --release --example reflate -- FRAME...`.

use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for path in std::env::args().skip(1) {
        let frame = std::fs::read(&path)?;
        let content = zstd_codec::Decoder::new().decode_to_vec(&frame, 1 << 34)?;
        let t = Instant::now();
        let c = zstd_reflate::reflate(&frame, &content)?;
        let made = t.elapsed();
        let profile = zstd_reflate::profile(&c)?;
        let t = Instant::now();
        let mut back = Vec::new();
        zstd_reflate::inflate(&c, &content, &mut back)?;
        let rebuilt = t.elapsed();
        let ok = if back == frame { "ok" } else { "MISMATCH" };
        println!(
            "{path}: frame {} B, content {} B, corrections {} B ({:.1} %), {:?}; \
             reflated in {made:.1?}, inflated in {rebuilt:.1?}, {ok}",
            frame.len(),
            content.len(),
            c.len(),
            100.0 * c.len() as f64 / frame.len() as f64,
            profile,
        );
    }
    Ok(())
}
