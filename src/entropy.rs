//! Predict how libzstd 1.5.4 splits a block's sequences after parsing. The encoder
//! considers Huffman codes for literals and FSE for sequence codes, then chooses
//! compressed, raw or run-length blocks. It records block bounds, section headers
//! and tables in [`Block`] and returns the repeat offsets for the next block.

// Translated from hist.c, fse_compress.c, huf_compress.c, zstd_compress_literals.c,
// zstd_compress_sequences.c and zstd_compress.c of libzstd 1.5.4; see opt.rs for the
// library's license.

use zstd_codec::dissect::{Block, Sequence};

use crate::params::{Params, Strategy};
use crate::window::{Seq, Sink, new_rep, rep_offset};

const MAX_LL: u32 = 35;
const MAX_ML: u32 = 52;
const MAX_OFF: u32 = 31;
const DEFAULT_MAX_OFF: u32 = 28;
const LONG_NB_SEQ: usize = 0x7F00;
const FSE_DEFAULT_LOG: u32 = 11;
const FSE_MIN_LOG: u32 = 5;
const FSE_MAX_LOG: u32 = 12;
const LIT_HUF_LOG: u32 = 11;
const HUF_MAX_LOG: u32 = 12;
/// Below this many sequences, a part of a block is not split further.
const MIN_SEQUENCES_SPLIT: usize = 300;
const MAX_SPLITS: usize = 196;
/// Above this size, a compressed block that is a run of a byte is written as one.
const RLE_MAX: usize = 25;

/// `ERROR(GENERIC)`, as the library's costs carry it.
const ERROR: u64 = u64::MAX;

fn is_error(v: u64) -> bool {
    v > u64::MAX - 120
}

const LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const LL_NORM: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const ML_NORM: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const OF_NORM: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

const INV_PROB_LOG256: [u32; 256] = [
    0, 2048, 1792, 1642, 1536, 1453, 1386, 1329, 1280, 1236, 1197, 1162, 1130, 1100, 1073, 1047,
    1024, 1001, 980, 960, 941, 923, 906, 889, 874, 859, 844, 830, 817, 804, 791, 779, 768, 756,
    745, 734, 724, 714, 704, 694, 685, 676, 667, 658, 650, 642, 633, 626, 618, 610, 603, 595, 588,
    581, 574, 567, 561, 554, 548, 542, 535, 529, 523, 517, 512, 506, 500, 495, 489, 484, 478, 473,
    468, 463, 458, 453, 448, 443, 438, 434, 429, 424, 420, 415, 411, 407, 402, 398, 394, 390, 386,
    382, 377, 373, 370, 366, 362, 358, 354, 350, 347, 343, 339, 336, 332, 329, 325, 322, 318, 315,
    311, 308, 305, 302, 298, 295, 292, 289, 286, 282, 279, 276, 273, 270, 267, 264, 261, 258, 256,
    253, 250, 247, 244, 241, 239, 236, 233, 230, 228, 225, 222, 220, 217, 215, 212, 209, 207, 204,
    202, 199, 197, 194, 192, 190, 187, 185, 182, 180, 178, 175, 173, 171, 168, 166, 164, 162, 159,
    157, 155, 153, 151, 149, 146, 144, 142, 140, 138, 136, 134, 132, 130, 128, 126, 123, 121, 119,
    117, 115, 114, 112, 110, 108, 106, 104, 102, 100, 98, 96, 94, 93, 91, 89, 87, 85, 83, 82, 80,
    78, 76, 74, 73, 71, 69, 67, 66, 64, 62, 61, 59, 57, 55, 54, 52, 50, 49, 47, 46, 44, 42, 41, 39,
    37, 36, 34, 33, 31, 30, 28, 26, 25, 23, 22, 20, 19, 17, 16, 14, 13, 11, 10, 8, 7, 5, 4, 2, 1,
];

fn highbit(v: u32) -> u32 {
    31 - (v | 1).leading_zeros()
}

/// The library's number of a strategy, `ZSTD_fast` 1 to `ZSTD_btultra2` 9.
fn strategy_number(s: Strategy) -> u32 {
    s as u32 + 1
}

/// `ZSTD_minGain`.
fn min_gain(size: usize, strat: u32) -> usize {
    let log = if strat >= 8 { strat - 1 } else { 6 };
    (size >> log) + 2
}

// ---------------------------------------------------------------- histograms

/// `HIST_count_simple`: the counts of `src`, its largest symbol (from `max` down) and
/// its largest count.
fn hist(src: &[u8], max: u32) -> ([u32; 256], u32, u32) {
    let mut c = [0u32; 256];
    if src.is_empty() {
        return (c, 0, 0);
    }
    for &b in src {
        c[usize::from(b)] += 1;
    }
    let mut m = max.min(255) as usize;
    while m > 0 && c[m] == 0 {
        m -= 1;
    }
    let largest = c[..=m].iter().copied().max().unwrap_or(0);
    (c, m as u32, largest)
}

// ---------------------------------------------------------------- bits

/// A bit stream written forwards, lowest bits first (`BIT_CStream_t`).
#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl Bits {
    fn add(&mut self, v: u32, nb: u32) {
        if nb == 0 {
            return;
        }
        let v = u64::from(v) & ((1u64 << nb) - 1);
        self.acc |= v << self.n;
        self.n += nb;
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    /// `BIT_closeCStream`: an end mark, then the last partial byte.
    fn close(mut self) -> Vec<u8> {
        self.add(1, 1);
        if self.n > 0 {
            self.out.push(self.acc as u8);
        }
        self.out
    }
}

// ---------------------------------------------------------------- FSE

/// An FSE coding table (`FSE_CTable`).
#[derive(Clone, Debug)]
struct Fse {
    log: u32,
    /// Largest symbol the table has.
    max: u32,
    delta_bits: Vec<u32>,
    delta_state: Vec<i32>,
    next: Vec<u16>,
}

impl Fse {
    /// `FSE_buildCTable_wksp`.
    fn build(norm: &[i16], max: u32, log: u32) -> Option<Fse> {
        let size = 1u32 << log;
        let mask = size - 1;
        let step = (size >> 1) + (size >> 3) + 3;
        let n1 = max as usize + 1;
        let norm = norm.get(..n1)?;
        let mut cumul = vec![0u32; n1 + 1];
        let mut sym = vec![0u8; size as usize];
        let mut high = size - 1;
        for u in 1..=n1 {
            if norm[u - 1] == -1 {
                cumul[u] = cumul[u - 1] + 1;
                *sym.get_mut(high as usize)? = (u - 1) as u8;
                high = high.wrapping_sub(1);
            } else {
                cumul[u] = cumul[u - 1] + u32::try_from(norm[u - 1]).ok()?;
            }
        }
        cumul[n1] = size + 1;
        let mut pos = 0u32;
        for (s, &f) in norm.iter().enumerate() {
            for _ in 0..f.max(0) {
                *sym.get_mut(pos as usize)? = s as u8;
                pos = (pos + step) & mask;
                while pos > high {
                    pos = (pos + step) & mask;
                }
            }
        }
        let mut next = vec![0u16; size as usize];
        for (u, &s) in sym.iter().enumerate() {
            let c = cumul.get_mut(usize::from(s))?;
            *next.get_mut(*c as usize)? = (size + u as u32) as u16;
            *c += 1;
        }
        let mut delta_bits = vec![0u32; n1];
        let mut delta_state = vec![0i32; n1];
        let mut total = 0i32;
        for (s, &f) in norm.iter().enumerate() {
            match f {
                0 => delta_bits[s] = ((log + 1) << 16).wrapping_sub(size),
                -1 | 1 => {
                    delta_bits[s] = (log << 16).wrapping_sub(size);
                    delta_state[s] = total - 1;
                    total += 1;
                }
                f => {
                    let f = u32::try_from(f).ok()?;
                    let max_bits = log.checked_sub(highbit(f - 1))?;
                    let min_state = f << max_bits;
                    delta_bits[s] = (max_bits << 16).wrapping_sub(min_state);
                    delta_state[s] = total - f as i32;
                    total += f as i32;
                }
            }
        }
        Some(Fse {
            log,
            max,
            delta_bits,
            delta_state,
            next,
        })
    }

    /// `FSE_buildCTable_rle`.
    fn rle(s: u32) -> Fse {
        let n = s as usize + 1;
        Fse {
            log: 0,
            max: s,
            delta_bits: vec![0; n],
            delta_state: vec![0; n],
            next: vec![0, 0],
        }
    }

    fn step(&self, state: u32, nb: u32, s: usize) -> Option<u32> {
        let i = i64::from(state >> nb) + i64::from(*self.delta_state.get(s)?);
        Some(u32::from(*self.next.get(usize::try_from(i).ok()?)?))
    }

    /// `FSE_initCState2`: the state after the first symbol, `s`, which sheds no bits.
    fn init(&self, s: u8) -> Option<u32> {
        let s = usize::from(s);
        let db = *self.delta_bits.get(s)?;
        let nb = db.wrapping_add(1 << 15) >> 16;
        let v = (nb << 16).wrapping_sub(db);
        self.step(v, nb, s)
    }

    /// `FSE_encodeSymbol`: the bits `s` sheds from `state`, their number, the next state.
    fn encode(&self, state: u32, s: u8) -> Option<(u32, u32, u32)> {
        let s = usize::from(s);
        let nb = state.wrapping_add(*self.delta_bits.get(s)?) >> 16;
        if nb > 31 {
            return None;
        }
        Some((state, nb, self.step(state, nb, s)?))
    }

    /// `ZSTD_fseBitCost`.
    fn bit_cost(&self, count: &[u32], max: u32) -> u64 {
        if self.max < max {
            return ERROR;
        }
        let log = self.log;
        let bad = (log + 1) << 8;
        let mut cost = 0u64;
        for (s, &c) in count.iter().enumerate().take(max as usize + 1) {
            if c == 0 {
                continue;
            }
            let Some(&db) = self.delta_bits.get(s) else {
                return ERROR;
            };
            let min_bits = db >> 16;
            let threshold = (min_bits + 1) << 16;
            let delta = threshold.wrapping_sub(db.wrapping_add(1 << log));
            let normalized = delta.wrapping_shl(8) >> log;
            let bit_cost = ((min_bits + 1) << 8).wrapping_sub(normalized);
            if bit_cost >= bad {
                return ERROR;
            }
            cost += u64::from(c) * u64::from(bit_cost);
        }
        cost >> 8
    }
}

/// `FSE_minTableLog`.
fn fse_min_log(total: usize, max: u32) -> u32 {
    let src = highbit(total as u32) + 1;
    let symbols = highbit(max) + 2;
    src.min(symbols)
}

/// `FSE_optimalTableLog_internal`.
fn fse_optimal_log(max_log: u32, total: usize, max: u32, minus: u32) -> u32 {
    let max_bits_src = highbit((total as u32).wrapping_sub(1)).wrapping_sub(minus);
    let mut log = if max_log == 0 {
        FSE_DEFAULT_LOG
    } else {
        max_log
    };
    if max_bits_src < log {
        log = max_bits_src;
    }
    let min_bits = fse_min_log(total, max);
    if min_bits > log {
        log = min_bits;
    }
    log.clamp(FSE_MIN_LOG, FSE_MAX_LOG)
}

/// `FSE_normalizeCount`.
fn normalize(count: &[u32], total: usize, max: u32, log: u32, low_prob: bool) -> Option<Vec<i16>> {
    if !(FSE_MIN_LOG..=FSE_MAX_LOG).contains(&log) || log < fse_min_log(total, max) || total == 0 {
        return None;
    }
    const RTB: [u64; 8] = [
        0, 473_195, 504_333, 520_860, 550_000, 700_000, 750_000, 830_000,
    ];
    let n1 = max as usize + 1;
    let count = count.get(..n1)?;
    let low: i16 = if low_prob { -1 } else { 1 };
    let scale = 62 - log;
    let step = (1u64 << 62) / total as u64;
    let v_step = 1u64 << (scale - 20);
    let mut still = 1i32 << log;
    let (mut largest, mut largest_p) = (0usize, 0i16);
    let low_threshold = (total >> log) as u32;
    let mut norm = vec![0i16; n1];
    for (s, &c) in count.iter().enumerate() {
        if c as usize == total {
            return None;
        }
        if c == 0 {
            continue;
        }
        if c <= low_threshold {
            norm[s] = low;
            still -= 1;
        } else {
            let scaled = u64::from(c) * step;
            let mut p = (scaled >> scale) as i16;
            if p < 8 {
                let rest = v_step * RTB[p as usize];
                p += i16::from(scaled - ((p as u64) << scale) > rest);
            }
            if p > largest_p {
                largest_p = p;
                largest = s;
            }
            norm[s] = p;
            still -= i32::from(p);
        }
    }
    if -still >= i32::from(norm[largest] >> 1) {
        normalize_m2(&mut norm, log, count, total, max, low)?;
    } else {
        norm[largest] += still as i16;
    }
    Some(norm)
}

/// `FSE_normalizeM2`.
fn normalize_m2(
    norm: &mut [i16],
    log: u32,
    count: &[u32],
    total: usize,
    max: u32,
    low: i16,
) -> Option<()> {
    const NOT_YET: i16 = -2;
    let mut total = total as u64;
    let mut distributed = 0u32;
    let low_threshold = (total >> log) as u32;
    let mut low_one = ((total * 3) >> (log + 1)) as u32;
    for (s, &c) in count.iter().enumerate() {
        if c == 0 {
            norm[s] = 0;
        } else if c <= low_threshold {
            norm[s] = low;
            distributed += 1;
            total -= u64::from(c);
        } else if c <= low_one {
            norm[s] = 1;
            distributed += 1;
            total -= u64::from(c);
        } else {
            norm[s] = NOT_YET;
        }
    }
    let mut to_distribute = (1u32 << log).wrapping_sub(distributed);
    if to_distribute == 0 {
        return Some(());
    }
    if total / u64::from(to_distribute) > u64::from(low_one) {
        low_one = ((total * 3) / (u64::from(to_distribute) * 2)) as u32;
        for (s, &c) in count.iter().enumerate() {
            if norm[s] == NOT_YET && c <= low_one {
                norm[s] = 1;
                distributed += 1;
                total -= u64::from(c);
            }
        }
        to_distribute = (1u32 << log).wrapping_sub(distributed);
    }
    if distributed == max + 1 {
        let (mut max_v, mut max_c) = (0usize, 0u32);
        for (s, &c) in count.iter().enumerate() {
            if c > max_c {
                max_v = s;
                max_c = c;
            }
        }
        norm[max_v] = norm[max_v].wrapping_add(to_distribute as i16);
        return Some(());
    }
    if total == 0 {
        if norm.iter().all(|&v| v <= 0) {
            return None;
        }
        let n1 = max as usize + 1;
        let mut s = 0usize;
        while to_distribute > 0 {
            if norm[s] > 0 {
                to_distribute -= 1;
                norm[s] += 1;
            }
            s = (s + 1) % n1;
        }
        return Some(());
    }
    let v_step_log = 62 - log;
    let mid = (1u64 << (v_step_log - 1)) - 1;
    let r_step = ((1u64 << v_step_log) * u64::from(to_distribute) + mid) / total;
    let mut tmp = mid;
    for (s, &c) in count.iter().enumerate() {
        if norm[s] == NOT_YET {
            let end = tmp + u64::from(c) * r_step;
            let weight = (end >> v_step_log) as u32 - (tmp >> v_step_log) as u32;
            if weight < 1 {
                return None;
            }
            norm[s] = weight as i16;
            tmp = end;
        }
    }
    Some(())
}

/// `FSE_writeNCount`.
fn write_ncount(norm: &[i16], max: u32, log: u32) -> Option<Vec<u8>> {
    if !(FSE_MIN_LOG..=FSE_MAX_LOG).contains(&log) {
        return None;
    }
    let mut out = Vec::new();
    let size = 1i32 << log;
    let n1 = max as usize + 1;
    let mut bits: u32 = log - FSE_MIN_LOG;
    let mut count_bits: u32 = 4;
    let mut remaining = size + 1;
    let mut threshold = size;
    let mut nb_bits = log as i32 + 1;
    let mut symbol = 0usize;
    let mut previous0 = false;
    let flush = |bits: &mut u32, count_bits: &mut u32, out: &mut Vec<u8>| {
        if *count_bits > 16 {
            out.push(*bits as u8);
            out.push((*bits >> 8) as u8);
            *bits >>= 16;
            *count_bits -= 16;
        }
    };
    while symbol < n1 && remaining > 1 {
        if previous0 {
            let mut start = symbol;
            while symbol < n1 && *norm.get(symbol)? == 0 {
                symbol += 1;
            }
            if symbol == n1 {
                break;
            }
            while symbol >= start + 24 {
                start += 24;
                bits = bits.wrapping_add(0xFFFF << count_bits);
                out.push(bits as u8);
                out.push((bits >> 8) as u8);
                bits >>= 16;
            }
            while symbol >= start + 3 {
                start += 3;
                bits = bits.wrapping_add(3 << count_bits);
                count_bits += 2;
            }
            bits = bits.wrapping_add(((symbol - start) as u32) << count_bits);
            count_bits += 2;
            flush(&mut bits, &mut count_bits, &mut out);
        }
        let mut count = i32::from(*norm.get(symbol)?);
        symbol += 1;
        let max_v = (2 * threshold - 1) - remaining;
        remaining -= count.abs();
        count += 1;
        if count >= threshold {
            count += max_v;
        }
        bits = bits.wrapping_add((count as u32) << count_bits);
        count_bits = (count_bits as i32 + nb_bits - i32::from(count < max_v)) as u32;
        previous0 = count == 1;
        if remaining < 1 {
            return None;
        }
        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
        flush(&mut bits, &mut count_bits, &mut out);
    }
    if remaining != 1 {
        return None;
    }
    let tail = [bits as u8, (bits >> 8) as u8];
    out.extend_from_slice(&tail[..count_bits.div_ceil(8) as usize]);
    Some(out)
}

/// `FSE_compress_usingCTable`: none for 2 symbols or fewer.
fn fse_compress(src: &[u8], t: &Fse) -> Option<Vec<u8>> {
    if src.len() <= 2 {
        return None;
    }
    let mut b = Bits::default();
    let mut ip = src.len();
    let (mut s1, mut s2);
    let enc = |b: &mut Bits, st: &mut u32, s: u8| -> Option<()> {
        let (v, nb, next) = t.encode(*st, s)?;
        b.add(v, nb);
        *st = next;
        Some(())
    };
    if src.len() & 1 == 1 {
        s1 = t.init(src[ip - 1])?;
        s2 = t.init(src[ip - 2])?;
        enc(&mut b, &mut s1, src[ip - 3])?;
        ip -= 3;
    } else {
        s2 = t.init(src[ip - 1])?;
        s1 = t.init(src[ip - 2])?;
        ip -= 2;
    }
    if (src.len() - 2) & 2 != 0 {
        enc(&mut b, &mut s2, src[ip - 1])?;
        enc(&mut b, &mut s1, src[ip - 2])?;
        ip -= 2;
    }
    while ip > 0 {
        enc(&mut b, &mut s2, src[ip - 1])?;
        enc(&mut b, &mut s1, src[ip - 2])?;
        enc(&mut b, &mut s2, src[ip - 3])?;
        enc(&mut b, &mut s1, src[ip - 4])?;
        ip = ip.checked_sub(4)?;
    }
    b.add(s2, t.log);
    b.add(s1, t.log);
    Some(b.close())
}

// ---------------------------------------------------------------- Huffman

/// Code lengths by symbol, 0 for none: what the library's `HUF_CElt` table holds that
/// sizes and tree descriptions depend on.
type Lengths = [u8; 256];

#[derive(Clone, Copy, Default)]
struct Node {
    count: u32,
    parent: u16,
    byte: u8,
    bits: u8,
}

const NO_SYMBOL: u32 = 0xF0F0_F0F0;
const RANK_TABLE: usize = 192;
const RANK_LOG_BEGIN: u32 = (RANK_TABLE as u32 - 1) - 32 - 1;
const RANK_CUTOFF: u32 = RANK_LOG_BEGIN + 7;
const START_NODE: i32 = 256;

fn rank_index(c: u32) -> usize {
    (if c < RANK_CUTOFF {
        c
    } else {
        highbit(c) + RANK_LOG_BEGIN
    }) as usize
}

fn insertion_sort(a: &mut [Node]) {
    for i in 1..a.len() {
        let key = a[i];
        let mut j = i;
        while j > 0 && a[j - 1].count < key.count {
            a[j] = a[j - 1];
            j -= 1;
        }
        a[j] = key;
    }
}

fn partition(a: &mut [Node], low: usize, high: usize) -> usize {
    let pivot = a[high].count;
    let mut i = low;
    for j in low..high {
        if a[j].count > pivot {
            a.swap(i, j);
            i += 1;
        }
    }
    a.swap(i, high);
    i
}

/// `HUF_simpleQuickSort`, by decreasing count: not stable, as the library's.
fn quick_sort(a: &mut [Node], mut low: i32, mut high: i32) {
    if high - low < 8 {
        if low <= high {
            insertion_sort(&mut a[low as usize..=high as usize]);
        }
        return;
    }
    while low < high {
        let idx = partition(a, low as usize, high as usize) as i32;
        if idx - low < high - idx {
            quick_sort(a, low, idx - 1);
            low = idx + 1;
        } else {
            quick_sort(a, idx + 1, high);
            high = idx - 1;
        }
    }
}

/// The nodes of a Huffman tree: `HUF_buildCTable_wksp`'s `huffNode0`, whose entry `i + 1`
/// is `huffNode[i]`.
struct Tree([Node; 512]);

impl Tree {
    fn at(&mut self, i: i32) -> Option<&mut Node> {
        self.0.get_mut(usize::try_from(i + 1).ok()?)
    }

    fn get(&self, i: i32) -> Option<Node> {
        self.0.get(usize::try_from(i + 1).ok()?).copied()
    }

    /// `HUF_sort`.
    fn sort(&mut self, count: &[u32; 256], max: u32) {
        let mut base = [0u32; RANK_TABLE];
        let mut curr = [0u32; RANK_TABLE];
        for &c in &count[..=max as usize] {
            base[rank_index(c)] += 1;
        }
        for n in (1..RANK_TABLE).rev() {
            base[n - 1] += base[n];
            curr[n - 1] = base[n - 1];
        }
        for (n, &c) in count[..=max as usize].iter().enumerate() {
            let r = rank_index(c) + 1;
            let pos = curr[r] as usize;
            curr[r] += 1;
            let node = &mut self.0[pos + 1];
            node.count = c;
            node.byte = n as u8;
        }
        for n in RANK_CUTOFF as usize..RANK_TABLE - 1 {
            let size = curr[n] - base[n];
            if size > 1 {
                let b = base[n] as usize + 1;
                quick_sort(&mut self.0[b..b + size as usize], 0, size as i32 - 1);
            }
        }
    }

    /// `HUF_buildTree`: the rank of the last symbol present.
    fn build(&mut self, max: u32) -> Option<i32> {
        let mut non_null = max as i32;
        while self.get(non_null)?.count == 0 {
            non_null -= 1;
        }
        if non_null < 1 {
            return None;
        }
        let mut low_s = non_null;
        let node_root = START_NODE + low_s - 1;
        let mut low_n = START_NODE;
        let sum = self
            .get(low_s)?
            .count
            .wrapping_add(self.get(low_s - 1)?.count);
        self.at(START_NODE)?.count = sum;
        self.at(low_s)?.parent = START_NODE as u16;
        self.at(low_s - 1)?.parent = START_NODE as u16;
        let mut node_nb = START_NODE + 1;
        low_s -= 2;
        for n in node_nb..=node_root {
            self.at(n)?.count = 1 << 30;
        }
        self.0[0].count = 1 << 31;
        while node_nb <= node_root {
            let mut pick = |t: &Tree| -> Option<i32> {
                Some(if t.get(low_s)?.count < t.get(low_n)?.count {
                    low_s -= 1;
                    low_s + 1
                } else {
                    low_n += 1;
                    low_n - 1
                })
            };
            let n1 = pick(self)?;
            let n2 = pick(self)?;
            let sum = self.get(n1)?.count.wrapping_add(self.get(n2)?.count);
            self.at(node_nb)?.count = sum;
            self.at(n1)?.parent = node_nb as u16;
            self.at(n2)?.parent = node_nb as u16;
            node_nb += 1;
        }
        self.at(node_root)?.bits = 0;
        for n in (START_NODE..node_root).rev() {
            let p = i32::from(self.get(n)?.parent);
            self.at(n)?.bits = self.get(p)?.bits.wrapping_add(1);
        }
        for n in 0..=non_null {
            let p = i32::from(self.get(n)?.parent);
            self.at(n)?.bits = self.get(p)?.bits.wrapping_add(1);
        }
        Some(non_null)
    }

    /// `HUF_setMaxHeight`.
    fn set_max_height(&mut self, last: i32, target: u32) -> Option<u32> {
        let largest = u32::from(self.get(last)?.bits);
        if largest <= target {
            return Some(largest);
        }
        let mut total: i32 = 0;
        let base_cost = 1i32 << (largest - target);
        let mut n = last;
        while u32::from(self.get(n)?.bits) > target {
            total += base_cost - (1i32 << (largest - u32::from(self.get(n)?.bits)));
            self.at(n)?.bits = target as u8;
            n -= 1;
        }
        while u32::from(self.get(n)?.bits) == target {
            n -= 1;
        }
        total >>= largest - target;
        let mut rank_last = [NO_SYMBOL; HUF_MAX_LOG as usize + 2];
        let mut current = target;
        let mut pos = n;
        while pos >= 0 {
            let b = u32::from(self.get(pos)?.bits);
            if b < current {
                current = b;
                *rank_last.get_mut((target - current) as usize)? = pos as u32;
            }
            pos -= 1;
        }
        let at = |r: &[u32], i: u32| -> Option<u32> { r.get(i as usize).copied() };
        while total > 0 {
            let mut nb = highbit(total as u32) + 1;
            while nb > 1 {
                let high = at(&rank_last, nb)?;
                let low = at(&rank_last, nb - 1)?;
                if high != NO_SYMBOL {
                    if low == NO_SYMBOL {
                        break;
                    }
                    let high_total = self.get(high as i32)?.count;
                    let low_total = self.get(low as i32)?.count.wrapping_mul(2);
                    if high_total <= low_total {
                        break;
                    }
                }
                nb -= 1;
            }
            while nb <= HUF_MAX_LOG && at(&rank_last, nb)? == NO_SYMBOL {
                nb += 1;
            }
            total -= 1i32 << (nb - 1);
            let r = at(&rank_last, nb)?;
            let node = self.at(r as i32)?;
            node.bits = node.bits.wrapping_add(1);
            if at(&rank_last, nb - 1)? == NO_SYMBOL {
                rank_last[nb as usize - 1] = r;
            }
            if r == 0 {
                rank_last[nb as usize] = NO_SYMBOL;
            } else {
                rank_last[nb as usize] = r - 1;
                if u32::from(self.get(r as i32 - 1)?.bits) != target.wrapping_sub(nb) {
                    rank_last[nb as usize] = NO_SYMBOL;
                }
            }
        }
        while total < 0 {
            if rank_last[1] == NO_SYMBOL {
                while u32::from(self.get(n)?.bits) == target {
                    n -= 1;
                }
                let node = self.at(n + 1)?;
                node.bits = node.bits.wrapping_sub(1);
                rank_last[1] = (n + 1) as u32;
                total += 1;
                continue;
            }
            let node = self.at(rank_last[1] as i32 + 1)?;
            node.bits = node.bits.wrapping_sub(1);
            rank_last[1] += 1;
            total += 1;
        }
        Some(target)
    }
}

/// `HUF_buildCTable_wksp`: the code lengths of the symbols up to `max`, at most
/// `max_bits` long, and the longest.
fn huf_build(count: &[u32; 256], max: u32, max_bits: u32) -> Option<(Lengths, u32)> {
    let max_bits = if max_bits == 0 { 11 } else { max_bits };
    let mut t = Tree([Node::default(); 512]);
    t.sort(count, max);
    let non_null = t.build(max)?;
    let longest = t.set_max_height(non_null, max_bits)?;
    if longest > HUF_MAX_LOG {
        return None;
    }
    let mut lengths = [0u8; 256];
    for n in 0..=max as i32 {
        let node = t.get(n)?;
        lengths[usize::from(node.byte)] = node.bits;
    }
    Some((lengths, longest))
}

/// `HUF_estimateCompressedSize`.
fn huf_estimate(t: &Lengths, count: &[u32; 256], max: u32) -> usize {
    let bits: usize = (0..=max as usize)
        .map(|s| usize::from(t[s]) * count[s] as usize)
        .sum();
    bits >> 3
}

/// `HUF_validateCTable`.
fn huf_valid(t: &Lengths, count: &[u32; 256], max: u32) -> bool {
    (0..=max as usize).all(|s| count[s] == 0 || t[s] != 0)
}

/// `HUF_compressWeights`: empty when not compressible, one byte for a single weight.
fn compress_weights(w: &[u8]) -> Option<Vec<u8>> {
    if w.len() <= 1 {
        return Some(Vec::new());
    }
    let (count, max, largest) = hist(w, HUF_MAX_LOG);
    if largest as usize == w.len() {
        return Some(vec![0]);
    }
    if largest == 1 {
        return Some(Vec::new());
    }
    let log = fse_optimal_log(6, w.len(), max, 2);
    let norm = normalize(&count, w.len(), max, log, false)?;
    let mut out = write_ncount(&norm, max, log)?;
    let t = Fse::build(&norm, max, log)?;
    match fse_compress(w, &t) {
        None => Some(Vec::new()),
        Some(c) => {
            out.extend_from_slice(&c);
            Some(out)
        }
    }
}

/// `HUF_writeCTable_wksp`: the tree description.
fn huf_write(t: &Lengths, max: u32, log: u32) -> Option<Vec<u8>> {
    let n = max as usize;
    let mut w: Vec<u8> = t[..n]
        .iter()
        .map(|&b| {
            if b == 0 {
                0
            } else {
                (log + 1 - u32::from(b)) as u8
            }
        })
        .collect();
    let c = compress_weights(&w)?;
    if c.len() > 1 && c.len() < n / 2 {
        let mut out = vec![c.len() as u8];
        out.extend_from_slice(&c);
        return Some(out);
    }
    if max > 128 {
        return None;
    }
    w.push(0);
    let mut out = vec![(128 + (max - 1)) as u8];
    for pair in w.chunks(2).take(n.div_ceil(2)) {
        out.push((pair[0] << 4) + pair.get(1).copied().unwrap_or(0));
    }
    out.truncate(n.div_ceil(2) + 1);
    Some(out)
}

/// `HUF_optimalTableLog`.
fn huf_optimal_log(max_log: u32, size: usize, max: u32, count: &[u32; 256], depth: bool) -> u32 {
    if !depth {
        return fse_optimal_log(max_log, size, max, 1);
    }
    let cardinality = count[..=max as usize].iter().filter(|&&c| c != 0).count() as u32;
    let min_log = highbit(cardinality) + 1;
    let mut opt_size = usize::MAX - 1;
    let mut opt_log = max_log;
    for guess in min_log..=max_log {
        let Some((t, max_bits)) = huf_build(count, max, guess) else {
            continue;
        };
        if max_bits < guess && guess > min_log {
            break;
        }
        let Some(h) = huf_write(&t, max, max_bits) else {
            continue;
        };
        let new_size = huf_estimate(&t, count, max) + h.len();
        if new_size > opt_size + 1 {
            break;
        }
        if new_size < opt_size {
            opt_size = new_size;
            opt_log = guess;
        }
    }
    opt_log
}

/// The size of a Huffman stream of `src` (`HUF_compress1X_usingCTable`).
fn huf_stream(t: &Lengths, src: &[u8]) -> usize {
    let bits: usize = src.iter().map(|&b| usize::from(t[usize::from(b)])).sum();
    bits / 8 + 1
}

/// The size of the streams of `src`, none if not compressible
/// (`HUF_compressCTable_internal`, past the `prefix` bytes of a tree description).
fn huf_streams(t: &Lengths, src: &[u8], four: bool, prefix: usize) -> Option<usize> {
    let size = if four {
        if src.len() < 12 {
            return None;
        }
        let seg = src.len().div_ceil(4);
        let mut total = 6;
        for part in src.chunks(seg) {
            let s = huf_stream(t, part);
            if s > 65535 {
                return None;
            }
            total += s;
        }
        total
    } else {
        huf_stream(t, src)
    };
    let total = prefix + size;
    (total < src.len() - 1).then_some(total)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Repeat {
    None,
    Check,
    Valid,
}

/// A Huffman table with its repeat mode (`ZSTD_hufCTables_t`).
#[derive(Clone)]
struct Huf {
    lengths: Lengths,
    repeat: Repeat,
}

/// What `HUF_compress_internal` returns.
enum HufOut {
    /// Not compressible.
    Zero,
    /// A single symbol.
    Rle,
    /// The section's size, its tree description included.
    Size(usize),
}

/// `HUF_compress_internal`, with `old` the table of the previous block, replaced by the
/// new one when it is used, and `repeat` its mode, `None` once a new table is used.
#[allow(clippy::too_many_arguments)]
fn huf_compress(
    src: &[u8],
    four: bool,
    old: &mut Lengths,
    repeat: &mut Repeat,
    prefer_repeat: bool,
    depth: bool,
    suspect: bool,
    desc: &mut Vec<u8>,
) -> Option<HufOut> {
    let n = src.len();
    let streams = |t: &Lengths, prefix: usize| {
        Some(match huf_streams(t, src, four, prefix) {
            Some(s) => HufOut::Size(s),
            None => HufOut::Zero,
        })
    };
    if n == 0 {
        return Some(HufOut::Zero);
    }
    if prefer_repeat && *repeat == Repeat::Valid {
        return streams(old, 0);
    }
    const SAMPLE: usize = 4096;
    if suspect && n >= SAMPLE * 10 {
        let a = hist(&src[..SAMPLE], 255).2;
        let b = hist(&src[n - SAMPLE..], 255).2;
        if (a + b) as usize <= ((2 * SAMPLE) >> 7) + 4 {
            return Some(HufOut::Zero);
        }
    }
    let (count, max, largest) = hist(src, 255);
    if largest as usize == n {
        return Some(HufOut::Rle);
    }
    if largest as usize <= (n >> 7) + 4 {
        return Some(HufOut::Zero);
    }
    if *repeat == Repeat::Check && !huf_valid(old, &count, max) {
        *repeat = Repeat::None;
    }
    if prefer_repeat && *repeat != Repeat::None {
        return streams(old, 0);
    }
    let log = huf_optimal_log(LIT_HUF_LOG, n, max, &count, depth);
    let (t, max_bits) = huf_build(&count, max, log)?;
    let h = huf_write(&t, max, max_bits)?;
    if *repeat != Repeat::None {
        let old_size = huf_estimate(old, &count, max);
        let new_size = huf_estimate(&t, &count, max);
        if old_size <= h.len() + new_size || h.len() + 12 >= n {
            return streams(old, 0);
        }
    }
    if h.len() + 12 >= n {
        return Some(HufOut::Zero);
    }
    *repeat = Repeat::None;
    *old = t;
    let out = streams(old, h.len());
    *desc = h;
    out
}

/// The header of a literals section stored or as a run (`ZSTD_noCompressLiterals`,
/// `ZSTD_compressRleLiteralsBlock`), `kind` 0 or 1.
fn lits_header(kind: u32, n: usize) -> Vec<u8> {
    let n = n as u32;
    if n <= 31 {
        vec![(kind + (n << 3)) as u8]
    } else if n <= 4095 {
        (kind + (1 << 2) + (n << 4)).to_le_bytes()[..2].to_vec()
    } else {
        (kind + (3 << 2) + (n << 4)).to_le_bytes()[..3].to_vec()
    }
}

/// A literals section: what [`Block`] keeps of it, and its size.
struct Lits {
    bytes: Vec<u8>,
    size: usize,
}

/// `ZSTD_compressLiterals`.
fn compress_literals(src: &[u8], prev: &Huf, next: &mut Huf, strat: u32, suspect: bool) -> Lits {
    *next = prev.clone();
    let n = src.len();
    let raw = || Lits {
        bytes: lits_header(0, n),
        size: lits_header(0, n).len() + n,
    };
    let min = if prev.repeat == Repeat::Valid {
        6
    } else {
        8 << (9 - strat).min(3)
    };
    if n < min {
        return raw();
    }
    let lh = 3 + usize::from(n >= 1024) + usize::from(n >= 16 << 10);
    let mut single = n < 256;
    let mut repeat = prev.repeat;
    if repeat == Repeat::Valid && lh == 3 {
        single = true;
    }
    let mut desc = Vec::new();
    let out = huf_compress(
        src,
        !single,
        &mut next.lengths,
        &mut repeat,
        strat < 4 && n <= 1024,
        strat >= 8,
        suspect,
        &mut desc,
    );
    let size = match out {
        Some(HufOut::Size(s)) if s < n - min_gain(n, strat) => s,
        Some(HufOut::Rle) => {
            *next = prev.clone();
            let mut bytes = lits_header(1, n);
            bytes.push(src[0]);
            let size = bytes.len();
            return Lits { bytes, size };
        }
        _ => {
            *next = prev.clone();
            return raw();
        }
    };
    let kind: u32 = if repeat != Repeat::None {
        3
    } else {
        next.repeat = Repeat::Check;
        2
    };
    let (n32, c32) = (n as u32, size as u32);
    let mut bytes = match lh {
        3 => (kind + (u32::from(!single) << 2) + (n32 << 4) + (c32 << 14)).to_le_bytes()[..3]
            .to_vec(),
        4 => (kind + (2 << 2) + (n32 << 4) + (c32 << 18))
            .to_le_bytes()
            .to_vec(),
        _ => {
            let mut b = (kind + (3 << 2) + (n32 << 4) + (c32 << 22))
                .to_le_bytes()
                .to_vec();
            b.push((c32 >> 10) as u8);
            b
        }
    };
    if kind == 2 {
        bytes.extend_from_slice(&desc);
    }
    Lits {
        bytes,
        size: lh + size,
    }
}

// ---------------------------------------------------------------- sequences

/// The three FSE tables and their repeat modes: literal lengths, offsets, match lengths.
#[derive(Clone)]
struct Tables {
    t: [Option<Fse>; 3],
    repeat: [Repeat; 3],
}

#[derive(Clone)]
struct Entropy {
    huf: Huf,
    fse: Tables,
}

impl Entropy {
    /// `ZSTD_reset_compressedBlockState`.
    fn new() -> Self {
        Entropy {
            huf: Huf {
                lengths: [0; 256],
                repeat: Repeat::None,
            },
            fse: Tables {
                t: [None, None, None],
                repeat: [Repeat::None; 3],
            },
        }
    }
}

const BASIC: u8 = 0;
const RLE: u8 = 1;
const COMPRESSED: u8 = 2;
const REPEAT: u8 = 3;

/// Per kind of code: largest code, table log, default distribution, its log and largest
/// code.
struct Kind {
    max: u32,
    log: u32,
    norm: &'static [i16],
    norm_log: u32,
    norm_max: u32,
}

const KINDS: [Kind; 3] = [
    Kind {
        max: MAX_LL,
        log: 9,
        norm: &LL_NORM,
        norm_log: 6,
        norm_max: MAX_LL,
    },
    Kind {
        max: MAX_OFF,
        log: 8,
        norm: &OF_NORM,
        norm_log: 5,
        norm_max: DEFAULT_MAX_OFF,
    },
    Kind {
        max: MAX_ML,
        log: 9,
        norm: &ML_NORM,
        norm_log: 6,
        norm_max: MAX_ML,
    },
];

/// `ZSTD_crossEntropyCost`.
fn cross_entropy(norm: &[i16], log: u32, count: &[u32], max: u32) -> u64 {
    let shift = 8 - log;
    let mut cost = 0u64;
    for (s, &c) in count.iter().enumerate().take(max as usize + 1) {
        let n = match norm.get(s) {
            Some(-1) | None => 1,
            Some(&v) => v.max(0) as u32,
        };
        let p = INV_PROB_LOG256
            .get((n << shift) as usize)
            .copied()
            .unwrap_or(0);
        cost += u64::from(c) * u64::from(p);
    }
    cost >> 8
}

/// `ZSTD_entropyCost`.
fn entropy_cost(count: &[u32], max: u32, total: usize) -> u64 {
    let mut cost = 0u64;
    for &c in &count[..=max as usize] {
        let mut norm = (256 * c as usize) / total;
        if c != 0 && norm == 0 {
            norm = 1;
        }
        cost += u64::from(c) * u64::from(INV_PROB_LOG256.get(norm).copied().unwrap_or(0));
    }
    cost >> 8
}

/// `ZSTD_NCountCost`.
fn ncount_cost(count: &[u32], max: u32, n: usize, log: u32) -> u64 {
    let log = fse_optimal_log(log, n, max, 2);
    normalize(count, n, max, log, n >= 2048)
        .and_then(|norm| write_ncount(&norm, max, log))
        .map_or(ERROR, |w| w.len() as u64)
}

/// `ZSTD_selectEncodingType`.
#[allow(clippy::too_many_arguments)]
fn select(
    repeat: &mut Repeat,
    count: &[u32],
    max: u32,
    most: usize,
    n: usize,
    k: &Kind,
    prev: Option<&Fse>,
    allowed: bool,
    strat: u32,
) -> u8 {
    if most == n {
        *repeat = Repeat::None;
        if allowed && n <= 2 {
            return BASIC;
        }
        return RLE;
    }
    if strat < 4 {
        if allowed {
            let mult = 10 - strat as usize;
            let dynamic_min = ((1usize << k.norm_log) * mult) >> 3;
            if *repeat == Repeat::Valid && n < 1000 {
                return REPEAT;
            }
            if n < dynamic_min || most < (n >> (k.norm_log - 1)) {
                *repeat = Repeat::None;
                return BASIC;
            }
        }
    } else {
        let basic = if allowed {
            cross_entropy(k.norm, k.norm_log, count, max)
        } else {
            ERROR
        };
        let repeat_cost = match (*repeat, prev) {
            (Repeat::None, _) | (_, None) => ERROR,
            (_, Some(t)) => t.bit_cost(count, max),
        };
        let compressed =
            (ncount_cost(count, max, n, k.log) << 3).wrapping_add(entropy_cost(count, max, n));
        if basic <= repeat_cost && basic <= compressed {
            *repeat = Repeat::None;
            return BASIC;
        }
        if repeat_cost <= compressed {
            return REPEAT;
        }
    }
    *repeat = Repeat::Check;
    COMPRESSED
}

/// The codes of sequences (`ZSTD_seqToCodes`): literal lengths, offsets, match lengths.
fn codes(seqs: &[Seq]) -> [Vec<u8>; 3] {
    let ll = |v: u32| -> u8 {
        const CODE: [u8; 64] = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16, 17, 17, 18, 18, 19, 19,
            20, 20, 20, 20, 21, 21, 21, 21, 22, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 23, 23, 23,
            23, 23, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
        ];
        let v = v.min(0x1_FFFF);
        if v > 63 {
            (highbit(v) + 19) as u8
        } else {
            CODE[v as usize]
        }
    };
    let ml = |v: u32| -> u8 {
        const CODE: [u8; 128] = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32, 32, 33, 33, 34, 34, 35, 35, 36, 36, 36, 36, 37, 37,
            37, 37, 38, 38, 38, 38, 38, 38, 38, 38, 39, 39, 39, 39, 39, 39, 39, 39, 40, 40, 40, 40,
            40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41,
            41, 41, 41, 41, 41, 41, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
            42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
        ];
        let v = v.min(0x1_FFFF);
        if v > 127 {
            (highbit(v) + 36) as u8
        } else {
            CODE[v as usize]
        }
    };
    let mut c = [
        Vec::with_capacity(seqs.len()),
        Vec::with_capacity(seqs.len()),
        Vec::with_capacity(seqs.len()),
    ];
    for &(lit, off, len) in seqs {
        c[0].push(ll(lit));
        c[1].push(highbit(off) as u8);
        c[2].push(ml(len.saturating_sub(3)));
    }
    c
}

/// What `ZSTD_buildSequencesStatistics` chooses: the modes, the table descriptions, the
/// size of the last one written.
struct Stats {
    modes: [u8; 3],
    tables: Vec<u8>,
    last_count: usize,
}

/// `ZSTD_buildSequencesStatistics`.
fn seq_stats(codes: &[Vec<u8>; 3], prev: &Tables, next: &mut Tables, strat: u32) -> Option<Stats> {
    let n = codes[0].len();
    let mut st = Stats {
        modes: [0; 3],
        tables: Vec::new(),
        last_count: 0,
    };
    for (f, k) in KINDS.iter().enumerate() {
        let c = &codes[f];
        let (mut count, max, most) = hist(c, k.max);
        let allowed = f != 1 || max <= DEFAULT_MAX_OFF;
        next.repeat[f] = prev.repeat[f];
        let mode = select(
            &mut next.repeat[f],
            &count,
            max,
            most as usize,
            n,
            k,
            prev.t[f].as_ref(),
            allowed,
            strat,
        );
        st.modes[f] = mode;
        match mode {
            RLE => {
                next.t[f] = Some(Fse::rle(max));
                st.tables.push(c[0]);
            }
            REPEAT => next.t[f] = prev.t[f].clone(),
            BASIC => next.t[f] = Some(Fse::build(k.norm, k.norm_max, k.norm_log)?),
            _ => {
                let log = fse_optimal_log(k.log, n, max, 2);
                let mut total = n;
                let last = &mut count[usize::from(*c.last()?)];
                if *last > 1 {
                    *last -= 1;
                    total -= 1;
                }
                let norm = normalize(&count, total, max, log, total >= 2048)?;
                let w = write_ncount(&norm, max, log)?;
                next.t[f] = Some(Fse::build(&norm, max, log)?);
                st.last_count = w.len();
                st.tables.extend_from_slice(&w);
            }
        }
    }
    Some(st)
}

/// The size of the sequences bitstream (`ZSTD_encodeSequences`).
fn seq_stream(t: &Tables, codes: &[Vec<u8>; 3], seqs: &[Seq]) -> Option<usize> {
    let [Some(llt), Some(oft), Some(mlt)] = &t.t else {
        return None;
    };
    let n = seqs.len();
    let [llc, ofc, mlc] = codes;
    let extra = |i: usize| -> u64 {
        u64::from(LL_BITS[usize::from(llc[i])])
            + u64::from(ML_BITS[usize::from(mlc[i])])
            + u64::from(ofc[i])
    };
    let mut sml = mlt.init(mlc[n - 1])?;
    let mut sof = oft.init(ofc[n - 1])?;
    let mut sll = llt.init(llc[n - 1])?;
    let mut bits = extra(n - 1);
    for i in (0..n - 1).rev() {
        for (t, s, c) in [
            (oft, &mut sof, ofc[i]),
            (mlt, &mut sml, mlc[i]),
            (llt, &mut sll, llc[i]),
        ] {
            let (_, nb, next) = t.encode(*s, c)?;
            bits += u64::from(nb);
            *s = next;
        }
        bits += extra(i);
    }
    bits += u64::from(mlt.log + oft.log + llt.log);
    Some((bits / 8 + 1) as usize)
}

/// The sequences section header: count and modes.
fn seq_header(n: usize, modes: Option<[u8; 3]>) -> Vec<u8> {
    let mut h = if n < 128 {
        vec![n as u8]
    } else if n < LONG_NB_SEQ {
        vec![((n >> 8) + 0x80) as u8, n as u8]
    } else {
        let v = (n - LONG_NB_SEQ) as u16;
        vec![0xFF, v as u8, (v >> 8) as u8]
    };
    if let Some(m) = modes {
        h.push((m[0] << 6) + (m[1] << 4) + (m[2] << 2));
    }
    h
}

/// A compressed block's body: what [`Block`] keeps of it and its size.
struct Body {
    literals: Vec<u8>,
    tables: Vec<u8>,
    size: usize,
}

/// The literals of a block's sequences, its last literals included.
fn literals(src: &[u8], seqs: &[Seq]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    for &(lit, _, len) in seqs {
        out.extend_from_slice(src.get(pos..pos + lit as usize).unwrap_or(&[]));
        pos += (lit + len) as usize;
    }
    out.extend_from_slice(src.get(pos.min(src.len())..).unwrap_or(&[]));
    out
}

// ---------------------------------------------------------------- blocks

/// The encoder's state through a job: the entropy tables of the last block kept
/// compressed, and whether the next block is the job's first.
pub(crate) struct Encoder<'a> {
    content: &'a [u8],
    strat: u32,
    split: bool,
    prev: Entropy,
    first: bool,
    /// [`Sink::savings`].
    savings: i64,
    pub blocks: Vec<Block>,
}

impl<'a> Encoder<'a> {
    pub(crate) fn new(content: &'a [u8], p: &Params) -> Self {
        Encoder {
            content,
            strat: strategy_number(p.strategy),
            split: p.strategy >= Strategy::BtOpt && p.window_log >= 17,
            prev: Entropy::new(),
            first: true,
            savings: 0,
            blocks: Vec::new(),
        }
    }

    /// `ZSTD_entropyCompressSeqStore`: none when the block is better stored.
    fn compress(
        &self,
        seqs: &[Seq],
        lits: &[u8],
        src_len: usize,
        next: &mut Entropy,
    ) -> Option<Body> {
        let n = seqs.len();
        let suspect = n == 0 || lits.len() / n >= 20;
        let l = compress_literals(lits, &self.prev.huf, &mut next.huf, self.strat, suspect);
        let (tables, size) = if n == 0 {
            next.fse = self.prev.fse.clone();
            (seq_header(0, None), l.size + 1)
        } else {
            let c = codes(seqs);
            let st = seq_stats(&c, &self.prev.fse, &mut next.fse, self.strat)?;
            let stream = seq_stream(&next.fse, &c, seqs)?;
            if st.last_count != 0 && st.last_count + stream < 4 {
                return None;
            }
            let mut tables = seq_header(n, Some(st.modes));
            tables.extend_from_slice(&st.tables);
            let size = l.size + tables.len() + stream;
            (tables, size)
        };
        let max = src_len.wrapping_sub(min_gain(src_len, self.strat));
        (size < max).then_some(Body {
            literals: l.bytes,
            tables,
            size,
        })
    }

    /// One block or part of one (`ZSTD_compressSeqStore_singleBlock`,
    /// `ZSTD_compressBlock_internal`): whether it is kept compressed.
    fn single(&mut self, src: &[u8], seqs: &[Seq], lits: &[u8]) -> bool {
        let mut next = Entropy::new();
        let body = self.compress(seqs, lits, src.len(), &mut next);
        let size = body.as_ref().map_or(0, |b| b.size);
        let rle =
            !self.first && size < RLE_MAX && !src.is_empty() && src.iter().all(|&b| b == src[0]);
        let kept = match body {
            _ if rle => {
                self.blocks.push(Block::Rle(src[0], src.len() as u32));
                self.savings += src.len() as i64 - 4;
                false
            }
            None => {
                self.blocks.push(Block::Raw(src.len() as u32));
                self.savings -= 3;
                false
            }
            Some(b) => {
                self.savings += src.len() as i64 - (b.size as i64 + 3);
                self.blocks.push(Block::Compressed {
                    literals: b.literals,
                    tables: b.tables,
                    sequences: seqs
                        .iter()
                        .map(|&(lit, off, len)| Sequence { lit, off, len })
                        .collect(),
                });
                self.prev = next;
                true
            }
        };
        if self.prev.fse.repeat[1] == Repeat::Valid {
            self.prev.fse.repeat[1] = Repeat::Check;
        }
        kept
    }

    /// The size `ZSTD_buildEntropyStatisticsAndEstimateSubBlockSize` estimates for
    /// sequences and their literals.
    fn estimate(&self, seqs: &[Seq], lits: &[u8]) -> Option<usize> {
        let mut next = Entropy::new();
        let (kind, desc) = self.literal_stats(lits, &mut next.huf)?;
        let n = seqs.len();
        let c = codes(seqs);
        let st = seq_stats(&c, &self.prev.fse, &mut next.fse, self.strat)?;
        let lits_size = match kind {
            BASIC => lits.len(),
            RLE => 1,
            _ => {
                let (count, max, _) = hist(lits, 255);
                let mut e = huf_estimate(&next.huf.lengths, &count, max);
                if kind == COMPRESSED {
                    e += desc;
                }
                if lits.len() >= 256 {
                    e += 6;
                }
                e + 3 + usize::from(lits.len() >= 1024) + usize::from(lits.len() >= 16 << 10)
            }
        };
        let mut seq_size = 2 + usize::from(n >= 128) + usize::from(n >= LONG_NB_SEQ);
        for (f, k) in KINDS.iter().enumerate() {
            let (count, max, _) = hist(&c[f], k.max);
            let mut bits = match st.modes[f] {
                BASIC => cross_entropy(k.norm, k.norm_log, &count, max),
                RLE => 0,
                _ => next.fse.t[f]
                    .as_ref()
                    .map_or(ERROR, |t| t.bit_cost(&count, max)),
            };
            if is_error(bits) {
                seq_size += n * 10;
                continue;
            }
            for &x in &c[f] {
                bits += match f {
                    0 => u64::from(LL_BITS[usize::from(x)]),
                    1 => u64::from(x),
                    _ => u64::from(ML_BITS[usize::from(x)]),
                };
            }
            seq_size += (bits >> 3) as usize;
        }
        seq_size += st.tables.len();
        Some(seq_size + lits_size + 3)
    }

    /// `ZSTD_buildBlockEntropyStats_literals`: the mode and the size of the tree
    /// description.
    fn literal_stats(&self, src: &[u8], next: &mut Huf) -> Option<(u8, usize)> {
        let prev = &self.prev.huf;
        *next = prev.clone();
        let n = src.len();
        let min = if prev.repeat == Repeat::Valid { 6 } else { 63 };
        if n <= min {
            return Some((BASIC, 0));
        }
        let (count, max, largest) = hist(src, 255);
        if largest as usize == n {
            return Some((RLE, 0));
        }
        if largest as usize <= (n >> 7) + 4 {
            return Some((BASIC, 0));
        }
        let mut repeat = prev.repeat;
        if repeat == Repeat::Check && !huf_valid(&prev.lengths, &count, max) {
            repeat = Repeat::None;
        }
        next.lengths = [0; 256];
        let log = huf_optimal_log(LIT_HUF_LOG, n, max, &count, self.strat >= 8);
        let (t, max_bits) = huf_build(&count, max, log)?;
        next.lengths = t;
        let new_size = huf_estimate(&t, &count, max);
        let h = huf_write(&t, max, max_bits)?.len();
        if repeat != Repeat::None {
            let old = huf_estimate(&prev.lengths, &count, max);
            if old < n && (old <= h + new_size || h + 12 >= n) {
                *next = prev.clone();
                return Some((REPEAT, 0));
            }
        }
        if new_size + h >= n {
            *next = prev.clone();
            return Some((BASIC, 0));
        }
        next.repeat = Repeat::Check;
        Some((COMPRESSED, h))
    }

    /// `ZSTD_deriveBlockSplitsHelper`.
    fn splits(&self, seqs: &[Seq], lits: &Chunks, a: usize, b: usize, out: &mut Vec<usize>) {
        if b - a < MIN_SEQUENCES_SPLIT || out.len() >= MAX_SPLITS {
            return;
        }
        let mid = (a + b) / 2;
        let est = |x: usize, y: usize| self.estimate(&seqs[x..y], lits.of(x, y));
        let (Some(full), Some(first), Some(second)) = (est(a, b), est(a, mid), est(mid, b)) else {
            return;
        };
        if first + second < full {
            self.splits(seqs, lits, a, mid, out);
            out.push(mid);
            self.splits(seqs, lits, mid, b, out);
        }
    }

    /// `ZSTD_compressBlock_splitBlock_internal`: the offsets the next block starts from.
    fn split_block(
        &mut self,
        src: &[u8],
        mut seqs: Vec<Seq>,
        rep: [u32; 3],
        after: [u32; 3],
    ) -> [u32; 3] {
        let all = literals(src, &seqs);
        let chunks = Chunks::new(&seqs, &all);
        let mut cuts = Vec::new();
        if seqs.len() > 4 {
            self.splits(&seqs, &chunks, 0, seqs.len(), &mut cuts);
        }
        if cuts.is_empty() {
            return if self.single(src, &seqs, &all) {
                after
            } else {
                rep
            };
        }
        cuts.push(seqs.len());
        let (mut d, mut c) = (rep, rep);
        let mut from = 0usize;
        let mut pos = 0usize;
        let n_cuts = cuts.len();
        for (i, &to) in cuts.iter().enumerate() {
            let mut len: usize = seqs[from..to]
                .iter()
                .map(|&(l, _, m)| (l + m) as usize)
                .sum();
            if i + 1 == n_cuts {
                len = src.len().saturating_sub(pos);
            }
            let original = d;
            // ZSTD_seqStore_resolveOffCodes.
            for q in &mut seqs[from..to] {
                let ll0 = q.0 == 0;
                let off = q.1;
                if off <= 3 {
                    let dr = rep_offset(&d, off, ll0);
                    let cr = rep_offset(&c, off, ll0);
                    if dr != cr {
                        q.1 = cr.wrapping_add(3);
                    }
                }
                d = new_rep(d, q.1, ll0);
                c = new_rep(c, off, ll0);
            }
            let part = src.get(pos..pos + len).unwrap_or(&[]);
            let kept = self.single(part, &seqs[from..to], chunks.of(from, to));
            if !kept {
                d = original;
            }
            pos += len;
            from = to;
        }
        d
    }
}

/// The literals of runs of sequences, the last run with the block's last literals.
struct Chunks<'a> {
    all: &'a [u8],
    /// Where the literals of each sequence start, then the end of those of the last.
    at: Vec<usize>,
}

impl<'a> Chunks<'a> {
    fn new(seqs: &[Seq], all: &'a [u8]) -> Self {
        let mut at = Vec::with_capacity(seqs.len() + 1);
        let mut p = 0usize;
        for &(l, _, _) in seqs {
            at.push(p);
            p += l as usize;
        }
        at.push(p);
        Chunks { all, at }
    }

    fn of(&self, a: usize, b: usize) -> &'a [u8] {
        let end = if b + 1 == self.at.len() {
            self.all.len()
        } else {
            self.at[b]
        };
        self.all.get(self.at[a]..end).unwrap_or(&[])
    }
}

impl Sink for Encoder<'_> {
    fn job(&mut self) {
        self.prev = Entropy::new();
        self.first = true;
        self.savings = 0;
    }

    fn savings(&self) -> i64 {
        self.savings
    }

    fn block(
        &mut self,
        start: usize,
        end: usize,
        rep: [u32; 3],
        parsed: Option<(Vec<Seq>, [u32; 3])>,
    ) -> [u32; 3] {
        let content = self.content;
        let src = content.get(start..end).unwrap_or(&[]);
        let next = match parsed {
            None => {
                self.blocks.push(Block::Raw(src.len() as u32));
                self.savings -= 3;
                rep
            }
            Some((seqs, after)) if self.split => self.split_block(src, seqs, rep, after),
            Some((seqs, after)) => {
                let lits = literals(src, &seqs);
                if self.single(src, &seqs, &lits) {
                    after
                } else {
                    rep
                }
            }
        };
        self.first = false;
        next
    }
}
