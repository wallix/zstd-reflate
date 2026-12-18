//! Derive parameters from the level (`clevels.h`, `ZSTD_getCParams_internal`,
//! `ZSTD_adjustCParams_internal`) and size worker jobs (`zstdmt_compress.c`).
//! libzstd 1.5.4 and 1.5.7–1.6.0 share these rules.

// Translated from clevels.h, zstd_compress.c and zstdmt_compress.c of libzstd; see opt.rs
// for the library's license.

/// Match finders in libzstd order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strategy {
    Fast,
    DFast,
    Greedy,
    Lazy,
    Lazy2,
    BtLazy2,
    BtOpt,
    BtUltra,
    BtUltra2,
}

use Strategy::*;

/// Which libzstd release [`crate::Profile::Native`] predicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    /// libzstd 1.5.4. In 1.5.0–1.5.5 the optimal parser prices literals, then
    /// a match.
    V1_5_4,
    /// libzstd 1.5.7. Since 1.5.6 the optimal parser prices a match, then literals,
    /// and lazy parsers skip incompressible runs. The 1.5.7 predictor also looks
    /// ahead in double fast, keeps one fewer entry per hash row and splits blocks
    /// before parsing as libzstd does through 1.6.0.
    V1_5_7,
}

/// How libzstd received the input, which decides where it starts blocks and jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feed {
    /// One thread streams chunks of up to 128 KiB through a wrapping input buffer
    /// (`zstd --single-thread`).
    Stream,
    /// Workers target four windows per job (1 MiB minimum).
    /// `zstd` and `dpkg` use workers by default.
    Workers,
    /// One call hands the whole input to one thread: `ZSTD_compress`, or `ZSTD_compress2`
    /// or `ZSTD_compressStream2` ending the frame in that call. One chunk, no wrap.
    Whole,
}

/// Encoder settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub window_log: u32,
    pub chain_log: u32,
    pub hash_log: u32,
    pub search_log: u32,
    pub min_match: u32,
    pub target_length: u32,
    pub strategy: Strategy,
    /// Which release supplies the match finder.
    pub release: Release,
}

/// Window, chain, hash and search logs, minimum match, target length, strategy.
type Row = (u32, u32, u32, u32, u32, u32, Strategy);

/// By the size of the content: unknown or above 256 KiB, up to 256 KiB, 128 KiB, 16 KiB.
const ROWS: [[Row; 23]; 4] = [
    [
        (19, 12, 13, 1, 6, 1, Fast),
        (19, 13, 14, 1, 7, 0, Fast),
        (20, 15, 16, 1, 6, 0, Fast),
        (21, 16, 17, 1, 5, 0, DFast),
        (21, 18, 18, 1, 5, 0, DFast),
        (21, 18, 19, 3, 5, 2, Greedy),
        (21, 18, 19, 3, 5, 4, Lazy),
        (21, 19, 20, 4, 5, 8, Lazy),
        (21, 19, 20, 4, 5, 16, Lazy2),
        (22, 20, 21, 4, 5, 16, Lazy2),
        (22, 21, 22, 5, 5, 16, Lazy2),
        (22, 21, 22, 6, 5, 16, Lazy2),
        (22, 22, 23, 6, 5, 32, Lazy2),
        (22, 22, 22, 4, 5, 32, BtLazy2),
        (22, 22, 23, 5, 5, 32, BtLazy2),
        (22, 23, 23, 6, 5, 32, BtLazy2),
        (22, 22, 22, 5, 5, 48, BtOpt),
        (23, 23, 22, 5, 4, 64, BtOpt),
        (23, 23, 22, 6, 3, 64, BtUltra),
        (23, 24, 22, 7, 3, 256, BtUltra2),
        (25, 25, 23, 7, 3, 256, BtUltra2),
        (26, 26, 24, 7, 3, 512, BtUltra2),
        (27, 27, 25, 9, 3, 999, BtUltra2),
    ],
    [
        (18, 12, 13, 1, 5, 1, Fast),
        (18, 13, 14, 1, 6, 0, Fast),
        (18, 14, 14, 1, 5, 0, DFast),
        (18, 16, 16, 1, 4, 0, DFast),
        (18, 16, 17, 3, 5, 2, Greedy),
        (18, 17, 18, 5, 5, 2, Greedy),
        (18, 18, 19, 3, 5, 4, Lazy),
        (18, 18, 19, 4, 4, 4, Lazy),
        (18, 18, 19, 4, 4, 8, Lazy2),
        (18, 18, 19, 5, 4, 8, Lazy2),
        (18, 18, 19, 6, 4, 8, Lazy2),
        (18, 18, 19, 5, 4, 12, BtLazy2),
        (18, 19, 19, 7, 4, 12, BtLazy2),
        (18, 18, 19, 4, 4, 16, BtOpt),
        (18, 18, 19, 4, 3, 32, BtOpt),
        (18, 18, 19, 6, 3, 128, BtOpt),
        (18, 19, 19, 6, 3, 128, BtUltra),
        (18, 19, 19, 8, 3, 256, BtUltra),
        (18, 19, 19, 6, 3, 128, BtUltra2),
        (18, 19, 19, 8, 3, 256, BtUltra2),
        (18, 19, 19, 10, 3, 512, BtUltra2),
        (18, 19, 19, 12, 3, 512, BtUltra2),
        (18, 19, 19, 13, 3, 999, BtUltra2),
    ],
    [
        (17, 12, 12, 1, 5, 1, Fast),
        (17, 12, 13, 1, 6, 0, Fast),
        (17, 13, 15, 1, 5, 0, Fast),
        (17, 15, 16, 2, 5, 0, DFast),
        (17, 17, 17, 2, 4, 0, DFast),
        (17, 16, 17, 3, 4, 2, Greedy),
        (17, 16, 17, 3, 4, 4, Lazy),
        (17, 16, 17, 3, 4, 8, Lazy2),
        (17, 16, 17, 4, 4, 8, Lazy2),
        (17, 16, 17, 5, 4, 8, Lazy2),
        (17, 16, 17, 6, 4, 8, Lazy2),
        (17, 17, 17, 5, 4, 8, BtLazy2),
        (17, 18, 17, 7, 4, 12, BtLazy2),
        (17, 18, 17, 3, 4, 12, BtOpt),
        (17, 18, 17, 4, 3, 32, BtOpt),
        (17, 18, 17, 6, 3, 256, BtOpt),
        (17, 18, 17, 6, 3, 128, BtUltra),
        (17, 18, 17, 8, 3, 256, BtUltra),
        (17, 18, 17, 10, 3, 512, BtUltra),
        (17, 18, 17, 5, 3, 256, BtUltra2),
        (17, 18, 17, 7, 3, 512, BtUltra2),
        (17, 18, 17, 9, 3, 512, BtUltra2),
        (17, 18, 17, 11, 3, 999, BtUltra2),
    ],
    [
        (14, 12, 13, 1, 5, 1, Fast),
        (14, 14, 15, 1, 5, 0, Fast),
        (14, 14, 15, 1, 4, 0, Fast),
        (14, 14, 15, 2, 4, 0, DFast),
        (14, 14, 14, 4, 4, 2, Greedy),
        (14, 14, 14, 3, 4, 4, Lazy),
        (14, 14, 14, 4, 4, 8, Lazy2),
        (14, 14, 14, 6, 4, 8, Lazy2),
        (14, 14, 14, 8, 4, 8, Lazy2),
        (14, 15, 14, 5, 4, 8, BtLazy2),
        (14, 15, 14, 9, 4, 8, BtLazy2),
        (14, 15, 14, 3, 4, 12, BtOpt),
        (14, 15, 14, 4, 3, 24, BtOpt),
        (14, 15, 14, 5, 3, 32, BtUltra),
        (14, 15, 15, 6, 3, 64, BtUltra),
        (14, 15, 15, 7, 3, 256, BtUltra),
        (14, 15, 15, 5, 3, 48, BtUltra2),
        (14, 15, 15, 6, 3, 128, BtUltra2),
        (14, 15, 15, 7, 3, 256, BtUltra2),
        (14, 15, 15, 8, 3, 256, BtUltra2),
        (14, 15, 15, 8, 3, 512, BtUltra2),
        (14, 15, 15, 9, 3, 512, BtUltra2),
        (14, 15, 15, 10, 3, 999, BtUltra2),
    ],
];

impl Params {
    /// Look up `level` (1–22) for `release`. Pass the declared byte count as `pledged`
    /// or `None` for unknown size.
    pub fn level(level: i32, release: Release, pledged: Option<u64>) -> Option<Params> {
        let row = usize::try_from(level)
            .ok()
            .filter(|&l| (1..=22).contains(&l))?;
        let table = pledged.map_or(0, |n| {
            usize::from(n <= 256 << 10) + usize::from(n <= 128 << 10) + usize::from(n <= 16 << 10)
        });
        let (mut w, mut c, mut h, s, l, t, strategy) = ROWS[table][row];
        if let Some(n) = pledged.filter(|&n| n <= 1 << 30) {
            let src_log = if n < 64 {
                6
            } else {
                32 - (n as u32 - 1).leading_zeros()
            };
            w = w.min(src_log);
            h = h.min(w + 1);
            // ZSTD_cycleLog: a binary tree covers half its table.
            let cycle = c - u32::from(strategy >= BtLazy2);
            if cycle > w {
                c -= cycle - w;
            }
        }
        Some(Params {
            window_log: w.max(10),
            chain_log: c,
            hash_log: h,
            search_log: s,
            min_match: l,
            target_length: t,
            strategy,
            release,
        })
    }

    /// Return 2 for `btultra` and `btultra2`, 0 for `btopt` and all others.
    pub fn opt_level(&self) -> u32 {
        if self.strategy >= BtUltra { 2 } else { 0 }
    }

    /// Check whether the parser uses `btultra2`.
    pub fn ultra2(&self) -> bool {
        self.strategy == BtUltra2
    }

    /// Size a worker job in bytes (`ZSTDMT_computeTargetJobLog`).
    pub fn job(&self) -> usize {
        1 << (self.window_log + 2).clamp(20, 30)
    }

    /// Return the overlap in bytes a worker preloads
    /// (`ZSTDMT_computeOverlapSize`).
    pub fn overlap(&self) -> usize {
        let log = match self.strategy {
            BtUltra2 => 9,
            BtUltra | BtOpt => 8,
            BtLazy2 | Lazy2 => 7,
            _ => 6,
        };
        let r = 9 - log;
        if r >= 8 {
            0
        } else {
            1 << (self.window_log - r)
        }
    }
}
