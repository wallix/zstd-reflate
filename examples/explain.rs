//! Report correction sizes and misses per native profile.
//! `cargo run --release --example explain -- FRAME native|native154 LEVEL WORKERS [...]`
//! Use `native154` for 1.5.4 and `1` for workers.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let frame = std::fs::read(&args[0])?;
    let content = zstd_codec::Decoder::new().decode_to_vec(&frame, 1 << 34)?;
    for p in args[1..].chunks(3) {
        let release = match p[0].as_str() {
            "native" => zstd_reflate::Release::V1_5_7,
            "native154" => zstd_reflate::Release::V1_5_4,
            other => return Err(format!("unknown predictor {other}").into()),
        };
        let profile = zstd_reflate::Profile::Native {
            level: p[1].parse()?,
            release,
            feed: if p[2] == "1" {
                zstd_reflate::Feed::Workers
            } else {
                zstd_reflate::Feed::Stream
            },
        };
        let c = zstd_reflate::reflate_with(&frame, &content, profile)?;
        println!("{profile:?}: {} B", c.len());
        println!("  {}", zstd_reflate::explain(&frame, &content, profile)?);
    }
    Ok(())
}
