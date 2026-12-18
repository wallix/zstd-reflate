//! libzstd feeds its match finders blocks of up to 128 KiB, which the 1.5.7 splitter
//! can cut shorter. One thread reads the input all at once or streams it through a
//! buffer one window plus one block long. When the buffer wraps, the match finder
//! uses the surviving bytes as an external dictionary.
//!
//! Workers reset their state for each job and preload up to one window of prior input.
//! Each job starts at index 2 for window bounds and table lookups, as in libzstd.

// Translated from zstd_compress.c, zstd_compress_internal.h and zstdmt_compress.c of
// libzstd 1.5.4 and 1.6.0; see opt.rs for the library's license.

use crate::params::{Feed, Params, Release};
use crate::presplit::{block_size, header_size};

pub(crate) const BLOCK: usize = 128 << 10;
pub(crate) const HASH_READ_SIZE: u32 = 8;
/// Below this, a block is not parsed (`MIN_CBLOCK_SIZE + ZSTD_blockHeaderSize + 1 + 1`).
const MIN_PARSED: usize = 7;
/// The index of a job's first position (`ZSTD_WINDOW_START_INDEX`).
pub(crate) const START: u32 = 2;

/// A `(literal length, offset value, match length)` tuple.
pub type Seq = (u32, u32, u32);

/// The library's window, in its index space.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Window {
    /// Index of the job's first byte.
    pub off: u32,
    pub low_limit: u32,
    pub dict_limit: u32,
    pub next_to_update: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DictMode {
    NoDict,
    ExtDict,
}

/// A match finder of the library over a job's content.
pub(crate) trait Finder {
    fn window(&mut self) -> &mut Window;
    /// `ZSTD_loadDictionaryContent`: fills the tables with the job's first `prefix`
    /// bytes, more than [`HASH_READ_SIZE`].
    fn load(&mut self, prefix: usize);
    /// The sequences of the block `[start, end)`, from the repeated offsets `rep`, which
    /// it leaves as the encoder holds them after.
    fn block(&mut self, start: usize, end: usize, rep: &mut [u32; 3], mode: DictMode) -> Vec<Seq>;
}

/// `ZSTD_newRep`.
pub(crate) fn new_rep(rep: [u32; 3], off_base: u32, ll0: bool) -> [u32; 3] {
    if off_base > 3 {
        return [off_base - 3, rep[0], rep[1]];
    }
    let code = off_base - 1 + u32::from(ll0);
    if code == 0 {
        return rep;
    }
    let off = if code == 3 {
        rep[0].wrapping_sub(1)
    } else {
        rep[code as usize]
    };
    let r2 = if code >= 2 { rep[1] } else { rep[2] };
    [off, rep[0], r2]
}

/// `ZSTD_resolveRepcodeToRawOffset`.
pub(crate) fn rep_offset(rep: &[u32; 3], off_base: u32, ll0: bool) -> u32 {
    match off_base - 1 + u32::from(ll0) {
        3 => rep[0].wrapping_sub(1),
        c => rep[c as usize],
    }
}

/// What the encoder does with the sequences of each block.
pub(crate) trait Sink {
    /// A job starts, from a new encoder state.
    fn job(&mut self);
    /// The block of content `[start, end)`, parsed from the repeated offsets `rep` into
    /// sequences after which the parser holds the offsets it gives, or not parsed when
    /// too small. Returns the repeated offsets the next block starts from.
    fn block(
        &mut self,
        start: usize,
        end: usize,
        rep: [u32; 3],
        parsed: Option<(Vec<Seq>, [u32; 3])>,
    ) -> [u32; 3];
    /// The content bytes of the job's blocks less the bytes they took, block headers
    /// included.
    fn savings(&self) -> i64;
}

/// The sequences the library chooses for `content` with `p`, told its size is `pledged`,
/// streamed, block by block, given to a sink `sink` makes for each job, in order.
/// `finder` makes the match finder of a job's content. Jobs start from a new state: they
/// run on up to `threads` threads.
#[allow(clippy::too_many_arguments)]
pub(crate) fn parse<'a, F: Finder, S: Sink + Send>(
    content: &'a [u8],
    p: Params,
    feed: Feed,
    pledged: Option<u64>,
    threads: usize,
    finder: &(dyn Fn(&'a [u8]) -> F + Sync),
    sink: &(dyn Fn() -> S + Sync),
) -> Vec<S> {
    let header = header_size(p.window_log, pledged);
    if feed != Feed::Workers {
        let mut s = sink();
        s.job();
        let stream = feed == Feed::Stream;
        let job = Job {
            data: content,
            prefix: 0,
            base: 0,
            rep: [1, 4, 8],
            wrap: stream,
            chunk: if stream {
                BLOCK.min(1 << p.window_log)
            } else {
                content.len().max(1)
            },
            header: (header, true),
        };
        job.parse(finder(content), p, &mut s);
        return vec![s];
    }
    let (job, overlap) = (p.job(), p.overlap());
    let starts: Vec<usize> = (0..)
        .map(|k| k * job)
        .take_while(|&s| s == 0 || s < content.len())
        .collect();
    crate::par::map(&starts, threads, &|&start| {
        let end = content.len().min(start + job);
        let prefix = start.saturating_sub(overlap);
        let data = &content[prefix..end];
        let mut s = sink();
        s.job();
        let job = Job {
            data,
            prefix: start - prefix,
            base: prefix,
            // Jobs after the first forget the repeated offsets (ZSTD_invalidateRepCodes)
            // and write the frame header of their own size before their first block.
            rep: if start == 0 { [1, 4, 8] } else { [0; 3] },
            wrap: false,
            chunk: 4 * BLOCK,
            header: if start == 0 {
                (header, true)
            } else {
                (header_size(p.window_log, Some((end - start) as u64)), false)
            },
        };
        job.parse(finder(data), p, &mut s);
        s
    })
}

/// A job: its content past its first `prefix` bytes, which the library loaded as raw
/// content first, at `base` in the content.
struct Job<'a> {
    data: &'a [u8],
    prefix: usize,
    base: usize,
    rep: [u32; 3],
    /// The content streams through an input buffer of a window and a block that wraps
    /// around.
    wrap: bool,
    /// What the encoder takes at once (`ZSTD_compress_frameChunk`): a block streamed to
    /// a single thread, four with workers, the whole content given at once.
    chunk: usize,
    /// The size of the frame header its encoder writes, and whether with its first chunk
    /// rather than before.
    header: (i64, bool),
}

impl Job<'_> {
    fn parse<F: Finder>(self, mut f: F, p: Params, sink: &mut dyn Sink) {
        let len = self.data.len();
        let window = 1u32 << p.window_log;
        let block = BLOCK.min(window as usize);
        let segment = window as usize + block;
        let chunk = self.chunk;
        let strat = p.strategy as u32 + 1;
        let mut rep = self.rep;
        let prefix = self.prefix;
        if prefix > HASH_READ_SIZE as usize {
            // ZSTD_loadDictionaryContent: 1.5.7 indexes only what its tables can tell
            // apart, the end of the prefix.
            let from = match p.release {
                Release::V1_5_4 => 0,
                Release::V1_5_7 => {
                    let log = (p.hash_log + 3).max(p.chain_log + 1).min(31);
                    prefix.saturating_sub(1 << log)
                }
            };
            f.window().next_to_update = from as u32 + START;
            f.load(prefix);
            f.window().next_to_update = prefix as u32 + START;
        }
        let mut seg_start = 0usize;
        let mut prev_seg_start: Option<usize> = None;
        let mut s = prefix;
        let mut first_chunk = true;
        while s < len {
            let chunk_end = len.min(s + chunk);
            let w = f.window();
            // ZSTD_window_update: the input buffer wraps around after a window and a block.
            if self.wrap && s > 0 && s.is_multiple_of(segment) {
                w.low_limit = w.dict_limit;
                w.dict_limit = s as u32 + w.off;
                if w.dict_limit - w.low_limit < HASH_READ_SIZE {
                    w.low_limit = w.dict_limit;
                }
                // Not contiguous: the tables resume at the new segment.
                w.next_to_update = w.dict_limit;
                prev_seg_start = Some(seg_start);
                seg_start = s;
            }
            if let Some(prev) = prev_seg_start {
                // The chunk overwrites the start of the previous segment.
                let old = prev as u32 + w.off;
                let o = (s - seg_start) as u32;
                let n = (chunk_end - s) as u32;
                if old + o + n > w.low_limit && old + o < w.dict_limit {
                    w.low_limit = w.dict_limit.min(old + o + n);
                }
            }
            // The header counts once the encoder wrote it.
            let lost = if first_chunk && self.header.1 {
                0
            } else {
                self.header.0
            };
            first_chunk = false;
            while s < chunk_end {
                let n = match p.release {
                    Release::V1_5_4 => block.min(chunk_end - s),
                    Release::V1_5_7 => block_size(
                        &self.data[s..chunk_end],
                        block,
                        strat,
                        sink.savings() - lost,
                    ),
                };
                rep = self.block(&mut f, s, n, window, rep, sink);
                s += n;
            }
        }
    }

    /// The block of `n` bytes at `s`, from the repeated offsets `rep`: those the next
    /// block starts from.
    fn block<F: Finder>(
        &self,
        f: &mut F,
        s: usize,
        n: usize,
        window: u32,
        rep: [u32; 3],
        sink: &mut dyn Sink,
    ) -> [u32; 3] {
        let base = self.base;
        let w = f.window();
        // ZSTD_window_enforceMaxDist, at the block's start.
        let start_idx = s as u32 + w.off;
        if start_idx > window {
            let low = start_idx - window;
            if w.low_limit < low {
                w.low_limit = low;
            }
            if w.dict_limit < w.low_limit {
                w.dict_limit = w.low_limit;
            }
        }
        if w.next_to_update < w.low_limit {
            w.next_to_update = w.low_limit;
        }
        if n < MIN_PARSED {
            return sink.block(base + s, base + s + n, rep, None);
        }
        // ZSTD_buildSeqStore: limited update after a very long match.
        let curr = s as u32 + w.off;
        if curr > w.next_to_update + 384 {
            w.next_to_update = curr - 192.min(curr - w.next_to_update - 384);
        }
        let mode = if w.low_limit < w.dict_limit {
            DictMode::ExtDict
        } else {
            DictMode::NoDict
        };
        let mut after = rep;
        let seqs = f.block(s, s + n, &mut after, mode);
        sink.block(base + s, base + s + n, rep, Some((seqs, after)))
    }
}

/// Four bytes from `p`, zeros past the end.
#[inline]
pub(crate) fn rd32(d: &[u8], p: usize) -> u32 {
    if let Some(&b) = d.get(p..).and_then(|s| s.first_chunk::<4>()) {
        return u32::from_le_bytes(b);
    }
    let mut b = [0u8; 4];
    for (i, x) in b.iter_mut().enumerate() {
        *x = d.get(p + i).copied().unwrap_or(0);
    }
    u32::from_le_bytes(b)
}

/// Eight bytes from `p`, zeros past the end.
#[inline]
pub(crate) fn rd64(d: &[u8], p: usize) -> u64 {
    if let Some(&b) = d.get(p..).and_then(|s| s.first_chunk::<8>()) {
        return u64::from_le_bytes(b);
    }
    let mut b = [0u8; 8];
    for (i, x) in b.iter_mut().enumerate() {
        *x = d.get(p + i).copied().unwrap_or(0);
    }
    u64::from_le_bytes(b)
}

#[inline]
pub(crate) fn hash4(d: &[u8], p: usize, h: u32) -> usize {
    (rd32(d, p).wrapping_mul(2_654_435_761) >> (32 - h)) as usize
}

/// `ZSTD_hashPtr`: a minimum match of 3 hashes 4 bytes.
#[inline]
pub(crate) fn hash(d: &[u8], p: usize, h: u32, mls: u32) -> usize {
    let shifted = |bytes: u32, prime: u64| {
        ((rd64(d, p) << (64 - 8 * bytes)).wrapping_mul(prime) >> (64 - h)) as usize
    };
    match mls {
        5 => shifted(5, 889_523_592_379),
        6 => shifted(6, 227_718_039_650_203),
        7 => shifted(7, 58_295_818_150_454_627),
        8 => (rd64(d, p).wrapping_mul(0xCF1B_BCDC_B7A5_6463) >> (64 - h)) as usize,
        _ => hash4(d, p, h),
    }
}

#[inline]
pub(crate) fn hash3(d: &[u8], p: usize, h: u32) -> usize {
    ((rd32(d, p) << 8).wrapping_mul(506_832_829) >> (32 - h)) as usize
}

/// Equal bytes from `a` and `b` on, `a` stopping at `limit`.
#[inline]
pub(crate) fn count(d: &[u8], mut a: usize, mut b: usize, limit: usize) -> usize {
    let start = a;
    while a + 8 <= limit {
        let x = u64::from_le_bytes(d[a..a + 8].try_into().unwrap_or([0; 8]));
        let y = u64::from_le_bytes(d[b..b + 8].try_into().unwrap_or([0; 8]));
        if x != y {
            return a - start + ((x ^ y).trailing_zeros() / 8) as usize;
        }
        a += 8;
        b += 8;
    }
    while a < limit && d[a] == d[b] {
        a += 1;
        b += 1;
    }
    a - start
}
