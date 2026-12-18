#![allow(clippy::unwrap_used)]

use super::*;

fn content(n: usize, seed: u64) -> Vec<u8> {
    let words = [
        "alpha ", "beta ", "gamma ", "delta\n", "epsilon ", "zeta ", "eta, ", "theta. ",
    ];
    let mut x = seed;
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x.is_multiple_of(7) {
            out.extend_from_slice(format!("{} ", x % 100_000).as_bytes());
        } else {
            out.extend_from_slice(words[(x % 8) as usize].as_bytes());
        }
    }
    out.truncate(n);
    out
}

fn back(c: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    inflate(c, content, &mut out).unwrap();
    out
}

#[test]
fn a_frame_of_the_predictor_costs_almost_nothing() {
    let plain = content(1_000_000, 1);
    let frame = Profile::Codec(Level::Better).predict(&plain).unwrap();
    let c = reflate(&frame, &plain).unwrap();
    assert_eq!(profile(&c).unwrap(), Profile::Codec(Level::Better));
    assert!(c.len() < 64, "{} bytes of corrections", c.len());
    assert!(back(&c, &plain) == frame);
}

#[test]
fn reference_frames_are_rebuilt_from_any_predictor() {
    let plain = content(3_000_000, 2);
    for (level, workers) in [(3, true), (3, false), (19, true), (1, false)] {
        let frame = libzstd::encode(level, workers, &plain).unwrap();
        let c = reflate(&frame, &plain).unwrap();
        assert!(back(&c, &plain) == frame, "{level} {workers}");
        // The native release of the linked library where it has the strategy.
        if level != 1 {
            assert_eq!(
                profile(&c).unwrap(),
                Profile::Native {
                    level,
                    release: Release::V1_5_7,
                    feed: if workers { Feed::Workers } else { Feed::Stream }
                }
            );
            assert!(c.len() < 64, "{} bytes of corrections", c.len());
        }
        for other in [
            Profile::Codec(Level::Best),
            Profile::Native {
                level: 19,
                release: Release::V1_5_4,
                feed: Feed::Stream,
            },
        ] {
            let c = reflate_with(&frame, &plain, other).unwrap();
            assert!(
                back(&c, &plain) == frame,
                "{level} {workers} with {other:?}"
            );
        }
    }
}

#[test]
fn a_frame_with_a_checksum_and_a_known_size_is_rebuilt() {
    let plain = content(500_000, 3);
    let mut frame = Vec::new();
    Encoder::new(Level::Fast)
        .with_checksum(true)
        .compress(&plain, &mut frame);
    let c = reflate(&frame, &plain).unwrap();
    assert!(back(&c, &plain) == frame);
}

#[test]
fn corrections_for_other_content_fail() {
    let plain = content(200_000, 4);
    let frame = Profile::Codec(Level::Fast).predict(&plain).unwrap();
    let c = reflate(&frame, &plain).unwrap();
    let mut other = plain.clone();
    other[100] ^= 1;
    let mut out = Vec::new();
    assert!(inflate(&c, &other, &mut out).is_err() || out != frame);
}

/// Text with a run of noise, which the reference library writes as raw blocks.
fn mixed(n: usize, seed: u64) -> Vec<u8> {
    let mut v = content(n, seed);
    let mut x = seed | 1;
    for b in &mut v[n / 4..n / 4 + 300_000] {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    v
}

#[test]
fn the_native_encoder_makes_the_frames_of_the_linked_library() {
    let plain = mixed(900_000, 5);
    for level in 16..=19 {
        let frame = libzstd::encode(level, false, &plain).unwrap();
        let native = Profile::Native {
            level,
            release: Release::V1_5_7,
            feed: Feed::Stream,
        };
        let (mine, theirs) = compare(&frame, &plain, native).unwrap();
        assert!(mine == theirs, "level {level}");
        let c = reflate_with(
            &frame,
            &plain,
            Profile::Native {
                level,
                release: Release::V1_5_7,
                feed: Feed::Stream,
            },
        )
        .unwrap();
        assert!(back(&c, &plain) == frame, "level {level}");
        assert!(
            c.len() < 64,
            "level {level}: {} bytes of corrections",
            c.len()
        );
    }
}

#[test]
fn a_single_thread_parses_on_once_its_input_buffer_wraps_around() {
    // Past a window of 4 MiB and a block, the input buffer starts over.
    let plain = mixed(4_600_000, 7);
    let frame = libzstd::encode(16, false, &plain).unwrap();
    let native = Profile::Native {
        level: 16,
        release: Release::V1_5_7,
        feed: Feed::Stream,
    };
    let (mine, theirs) = compare(&frame, &plain, native).unwrap();
    assert!(mine == theirs);
}

#[test]
fn frames_are_rebuilt_from_the_native_parser() {
    let plain = mixed(700_000, 6);
    let frame = Profile::Codec(Level::Best).predict(&plain).unwrap();
    let c = reflate_with(
        &frame,
        &plain,
        Profile::Native {
            level: 19,
            release: Release::V1_5_7,
            feed: Feed::Stream,
        },
    )
    .unwrap();
    assert!(back(&c, &plain) == frame);
}

#[test]
fn strong_frames_cost_almost_nothing() {
    let plain = mixed(5_000_000, 7);
    for level in [Level::Strong, Level::Max] {
        let frame = Profile::Codec(level).predict(&plain).unwrap();
        let c = reflate(&frame, &plain).unwrap();
        assert_eq!(profile(&c).unwrap(), Profile::Codec(level));
        assert!(c.len() < 64, "{level:?}: {} bytes of corrections", c.len());
        assert!(back(&c, &plain) == frame);
    }
}

#[test]
fn codec_windows_bound_those_frames_declare() {
    let plain = content(3_000_000, 8);
    for level in CODEC_LEVELS {
        let frame = Profile::Codec(level).predict(&plain).unwrap();
        let window = zstd_codec::frame_info(&frame).unwrap().window_size;
        assert!(window <= codec_window(level), "{level:?}: {window}");
    }
}

/// Frames libzstd 1.5.4 wrote: at level 19 with a worker, 33 MiB of text that repeats
/// every three blocks, in two jobs, and 200 kB of text whose size it was told; at level 3,
/// 9 MiB of the same text with a worker, in two jobs, and without, through the input
/// buffer that wraps around.
#[test]
fn the_native_encoder_makes_the_frames_of_libzstd_1_5_4() {
    let frames: [(&[u8], i32, bool); 4] = [
        (
            include_bytes!("fixtures/libzstd-1.5.4-l19-mt.zst"),
            19,
            true,
        ),
        (
            include_bytes!("fixtures/libzstd-1.5.4-l19-sized.zst"),
            19,
            true,
        ),
        (include_bytes!("fixtures/libzstd-1.5.4-l3-mt.zst"), 3, true),
        (include_bytes!("fixtures/libzstd-1.5.4-l3.zst"), 3, false),
    ];
    for (frame, level, workers) in frames {
        let plain = Decoder::new().decode_to_vec(frame, 1 << 26).unwrap();
        let native = Profile::Native {
            level,
            release: Release::V1_5_4,
            feed: if workers { Feed::Workers } else { Feed::Stream },
        };
        let (mine, theirs) = compare(frame, &plain, native).unwrap();
        assert!(mine == theirs, "{native:?}, {} bytes", plain.len());
        let c = reflate_with(frame, &plain, native).unwrap();
        assert!(back(&c, &plain) == frame, "{native:?}");
        // Blocks too: what is left is the frame header, and the last empty block a
        // stream ended apart writes.
        assert!(c.len() < 48, "{native:?}: {} bytes", c.len());
    }
}

/// The greedy and lazy parsers, with rows (levels 5–12) and a binary tree (13–15), then
/// small declared sizes, which take the hash chain below a window of 32 KiB.
#[test]
fn the_lazy_parsers_make_the_frames_of_the_linked_library() {
    let plain = mixed(2_500_000, 8);
    for level in [5, 6, 9, 13] {
        for workers in [false, true] {
            let frame = libzstd::encode(level, workers, &plain).unwrap();
            let native = Profile::Native {
                level,
                release: Release::V1_5_7,
                feed: if workers { Feed::Workers } else { Feed::Stream },
            };
            let (mine, theirs) = compare(&frame, &plain, native).unwrap();
            assert!(mine == theirs, "level {level} {workers}");
        }
    }
    for level in [5, 8, 11, 15] {
        let part = &plain[..12_000];
        let frame = zstd::bulk::compress(part, level).unwrap();
        let native = Profile::Native {
            level,
            release: Release::V1_5_7,
            feed: Feed::Stream,
        };
        let c = reflate_with(&frame, part, native).unwrap();
        assert!(back(&c, part) == frame, "level {level}");
        assert!(c.len() < 64, "level {level}: {} bytes", c.len());
    }
}

/// Content given whole (`ZSTD_compress`): one chunk the 1.5.7 splitter cuts across, and
/// no input buffer to wrap around past a window and a block (2 MiB at level 5).
#[test]
fn frames_written_in_one_call_are_predicted() {
    let plain = mixed(2_500_000, 9);
    for level in [3, 5, 9, 19] {
        let frame = zstd::bulk::compress(&plain, level).unwrap();
        let c = reflate(&frame, &plain).unwrap();
        assert_eq!(
            profile(&c).unwrap(),
            Profile::Native {
                level,
                release: Release::V1_5_7,
                feed: Feed::Whole,
            },
            "level {level}"
        );
        assert!(c.len() < 64, "level {level}: {} bytes", c.len());
    }
}
