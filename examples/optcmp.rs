//! Run `optcmp FRAME CONTENT [LEVEL]` to compare native matches with the frame's.
use std::collections::HashSet;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().collect();
    let content = std::fs::read(&a[2])?;
    let level = a.get(3).map_or(Ok(19), |l| l.parse())?;
    let frame = std::fs::read(&a[1])?;
    let t = std::time::Instant::now();
    let native = zstd_reflate::Profile::Native {
        level,
        release: zstd_reflate::Release::V1_5_7,
        feed: zstd_reflate::Feed::Stream,
    };
    let (mine, theirs) = zstd_reflate::compare(&frame, &content, native)?;
    eprintln!("parse {:?}", t.elapsed());
    let set: HashSet<_> = mine.iter().collect();
    let same = theirs.iter().filter(|m| set.contains(m)).count();
    println!(
        "mine {} theirs {} same {} ({:.3}%)",
        mine.len(),
        theirs.len(),
        same,
        100.0 * same as f64 / theirs.len().max(1) as f64
    );
    if let Some(i) = mine.iter().zip(&theirs).position(|(x, y)| x != y) {
        let lo = i.saturating_sub(3);
        println!("first diff at {i}");
        for k in lo..(i + 4).min(mine.len()).min(theirs.len()) {
            println!("  {:?}  {:?}", mine[k], theirs[k]);
        }
    }
    Ok(())
}
