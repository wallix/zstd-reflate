//! After saving 3 bytes, libzstd 1.5.7 and later can split a full block where byte
//! statistics change. Before parsing, `ZSTD_optimalBlockSize` calls the splitter in
//! `zstd_preSplit.c`.

// Translated from zstd_preSplit.c and zstd_compress.c of libzstd 1.6.0; see opt.rs for
// the library's license.

const FULL: usize = 128 << 10;
/// Parts compared (`CHUNKSIZE`).
const CHUNK: usize = 8 << 10;
/// Bytes counted at the borders and the middle (`SEGMENT_SIZE`).
const SEGMENT: usize = 512;
const PENALTY_RATE: u64 = 16;
const BASE: u64 = PENALTY_RATE - 2;
const KNUTH: u32 = 0x9e37_79b9;
/// The splitter of each strategy, from `fast` (1) to `btultra2` (9).
const LEVELS: [u32; 10] = [0, 0, 1, 2, 2, 3, 3, 4, 4, 4];

struct Fingerprint {
    events: [u32; 1024],
    count: u64,
}

impl Fingerprint {
    fn new() -> Self {
        Fingerprint {
            events: [0; 1024],
            count: 0,
        }
    }

    /// `recordFingerprint`: every `rate`-th pair of bytes of `src`, hashed to `hash_log`.
    fn record(&mut self, src: &[u8], rate: usize, hash_log: u32) {
        self.events[..1 << hash_log].fill(0);
        let limit = src.len() - 1;
        for n in (0..limit).step_by(rate) {
            let h = if hash_log == 8 {
                u32::from(src[n])
            } else {
                u32::from(u16::from_le_bytes([src[n], src[n + 1]])).wrapping_mul(KNUTH)
                    >> (32 - hash_log)
            };
            self.events[h as usize] += 1;
        }
        self.count = (limit / rate) as u64;
    }

    /// `HIST_add`.
    fn bytes(src: &[u8]) -> Self {
        let mut f = Fingerprint::new();
        for &b in src {
            f.events[usize::from(b)] += 1;
        }
        f.count = src.len() as u64;
        f
    }

    fn merge(&mut self, other: &Fingerprint) {
        for (a, b) in self.events.iter_mut().zip(other.events.iter()) {
            *a += b;
        }
        self.count += other.count;
    }
}

/// `fpDistance`.
fn distance(a: &Fingerprint, b: &Fingerprint, hash_log: u32) -> u64 {
    (0..1usize << hash_log)
        .map(|n| {
            (i64::from(a.events[n]) * b.count as i64 - i64::from(b.events[n]) * a.count as i64)
                .unsigned_abs()
        })
        .sum()
}

/// `compareFingerprints`: whether `new` is too different from `past`.
fn differ(past: &Fingerprint, new: &Fingerprint, penalty: u64, hash_log: u32) -> bool {
    let p50 = past.count * new.count;
    distance(past, new, hash_log) >= p50 * (BASE + penalty) / PENALTY_RATE
}

/// `ZSTD_splitBlock_byChunks`.
fn by_chunks(block: &[u8], level: usize) -> usize {
    const RATES: [usize; 4] = [43, 11, 5, 1];
    const LOGS: [u32; 4] = [8, 9, 10, 10];
    let (rate, log) = (RATES[level], LOGS[level]);
    let mut past = Fingerprint::new();
    let mut new = Fingerprint::new();
    past.record(&block[..CHUNK], rate, log);
    let mut penalty = 3;
    let mut pos = CHUNK;
    while pos <= FULL - CHUNK {
        new.record(&block[pos..pos + CHUNK], rate, log);
        if differ(&past, &new, penalty, log) {
            return pos;
        }
        past.merge(&new);
        penalty = penalty.saturating_sub(1);
        pos += CHUNK;
    }
    FULL
}

/// `ZSTD_splitBlock_fromBorders`.
fn from_borders(block: &[u8]) -> usize {
    let begin = Fingerprint::bytes(&block[..SEGMENT]);
    let end = Fingerprint::bytes(&block[FULL - SEGMENT..FULL]);
    if !differ(&begin, &end, 0, 8) {
        return FULL;
    }
    let middle = Fingerprint::bytes(&block[FULL / 2 - SEGMENT / 2..FULL / 2 + SEGMENT / 2]);
    let from_begin = distance(&begin, &middle, 8);
    let from_end = distance(&end, &middle, 8);
    if from_begin.abs_diff(from_end) < (SEGMENT * SEGMENT / 3) as u64 {
        FULL / 2
    } else if from_begin > from_end {
        32 << 10
    } else {
        96 << 10
    }
}

/// `ZSTD_optimalBlockSize` at the default splitter level: the size of the next block of
/// `src`, what is left of the content given to the encoder at once, by blocks of up to
/// `max`, with strategy `strat` (1 to 9), when the frame saved `savings` bytes so far.
pub(crate) fn block_size(src: &[u8], max: usize, strat: u32, savings: i64) -> usize {
    if src.len() < FULL || max < FULL {
        return src.len().min(max);
    }
    if savings < 3 {
        return FULL;
    }
    match LEVELS.get(strat as usize).copied().unwrap_or(4) {
        0 => from_borders(&src[..FULL]),
        l => by_chunks(&src[..FULL], l as usize - 1),
    }
}

/// The size of the frame header the library writes (`ZSTD_writeFrameHeader`), content size
/// flag set, no dictionary: `pledged` is the size it was told, if any.
pub(crate) fn header_size(window_log: u32, pledged: Option<u64>) -> i64 {
    let Some(p) = pledged else {
        return 6;
    };
    let single = (1u64 << window_log) >= p;
    let fcs = match u32::from(p >= 256) + u32::from(p >= 65536 + 256) + u32::from(p >= 0xFFFF_FFFF)
    {
        0 => i64::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    5 + i64::from(!single) + fcs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_cuts_where_the_bytes_change() {
        let mut block = vec![b'a'; FULL];
        for (i, b) in block[40 << 10..].iter_mut().enumerate() {
            *b = (i * 7919 % 251) as u8;
        }
        assert_eq!(block_size(&block, FULL, 9, 100), 40 << 10);
        assert_eq!(block_size(&block, FULL, 9, 2), FULL);
        assert_eq!(block_size(&block[..FULL - 1], FULL, 9, 100), FULL - 1);
        assert_eq!(block_size(&block, FULL, 1, 100), 32 << 10);
    }
}
