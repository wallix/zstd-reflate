//! Predict block sequences with libzstd's greedy and lazy parsers (`zstd_lazy.c`,
//! 1.5.4 and 1.5.7). Below a 32 KiB window they search a hash chain. At 32 KiB and
//! above they group recent positions into rows by hash. `btlazy2` always uses a
//! lazily sorted binary tree.
//!
//! Add the window offset to a position in the job to get libzstd's index. With an
//! external dictionary, the parser counts a match that crosses from the dictionary
//! into the adjacent prefix as one match.

// Translated from zstd_lazy.c and zstd_compress.c of libzstd 1.5.4 and 1.6.0; see opt.rs
// for the library's license.

use crate::params::{Params, Release, Strategy};
use crate::window::{DictMode, Finder, HASH_READ_SIZE, START, Seq, Window, count, hash, rd32};

/// `kSearchStrength`: positions searched before the step grows.
const SEARCH_STRENGTH: u32 = 8;
/// `kLazySkippingStep` (1.5.6 on): past this step, only the searched positions are added.
const LAZY_SKIPPING_STEP: usize = 8;
/// `ZSTD_ROW_HASH_TAG_BITS`.
const TAG_BITS: u32 = 8;
/// `ZSTD_ROW_HASH_CACHE_SIZE`: the row finder stops this much earlier.
const ROW_CACHE: usize = 8;
/// `ZSTD_DUBT_UNSORTED_MARK`.
const UNSORTED: u32 = 1;
/// The offset a search reports when it finds nothing.
const NO_OFFSET: u32 = 999_999_999;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    Chain,
    Row,
    Tree,
}

/// A slot of the binary tree, or none (the library's `dummy32`).
type Slot = Option<usize>;

fn highbit(v: u32) -> i64 {
    i64::from(31 - v.max(1).leading_zeros())
}

/// A bit per entry of `row` (16 to 64 tags) equal to `tag`, the first entry lowest.
fn tag_matches(row: &[u8], tag: u8) -> u64 {
    const LOW: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    let spread = u64::from(tag) * 0x0101_0101_0101_0101;
    let mut bits = 0u64;
    for (i, &c) in row.as_chunks::<8>().0.iter().enumerate() {
        let x = u64::from_le_bytes(c) ^ spread;
        // High bit of each zero byte, exactly: no carry crosses bytes.
        let zero = !(((x & LOW) + LOW) | x | LOW);
        // Gather the eight high bits into one byte, first byte lowest.
        let byte = (zero >> 7).wrapping_mul(0x0102_0408_1020_4080) >> 56;
        bits |= byte << (8 * i);
    }
    bits
}

pub(crate) struct Lazy<'a> {
    data: &'a [u8],
    w: Window,
    p: Params,
    method: Method,
    /// 0 greedy, 1 lazy, 2 lazy2 and btlazy2.
    depth: u32,
    /// `ZSTD_searchMax`'s minimum match, 4 to 6.
    mls: u32,
    hash: Vec<u32>,
    /// The hash chain, or the binary tree.
    chain: Vec<u32>,
    /// Row finder: a tag per entry, and the head of each row.
    tags: Vec<u8>,
    heads: Vec<u8>,
    row_log: u32,
    lazy_skipping: bool,
    v154: bool,
}

impl<'a> Lazy<'a> {
    pub(crate) fn new(data: &'a [u8], p: Params) -> Self {
        let method = match p.strategy {
            Strategy::BtLazy2 => Method::Tree,
            // ZSTD_resolveRowMatchFinderMode, with SIMD as on x86-64 and arm64.
            _ if p.window_log > 14 => Method::Row,
            _ => Method::Chain,
        };
        let depth = match p.strategy {
            Strategy::Greedy => 0,
            Strategy::Lazy => 1,
            _ => 2,
        };
        let row_log = p.search_log.clamp(4, 6);
        let rows = method == Method::Row;
        Lazy {
            data,
            w: Window {
                off: START,
                low_limit: START,
                dict_limit: START,
                next_to_update: START,
            },
            p,
            method,
            depth,
            mls: p.min_match.clamp(4, 6),
            hash: vec![0; 1 << p.hash_log],
            chain: if rows {
                Vec::new()
            } else {
                vec![0; 1 << p.chain_log]
            },
            tags: if rows {
                vec![0; 1 << p.hash_log]
            } else {
                Vec::new()
            },
            heads: if rows {
                vec![0; 1 << (p.hash_log - row_log)]
            } else {
                Vec::new()
            },
            row_log,
            lazy_skipping: false,
            v154: p.release == Release::V1_5_4,
        }
    }

    fn pos(&self, idx: u32) -> usize {
        (idx - self.w.off) as usize
    }

    /// `ZSTD_getLowestMatchIndex` and `ZSTD_getLowestPrefixIndex`: no dictionary is
    /// loaded.
    fn lowest(&self, curr: u32, valid: u32) -> u32 {
        let max = 1u32 << self.p.window_log;
        if curr.wrapping_sub(valid) > max {
            curr - max
        } else {
            valid
        }
    }

    /// The candidate at `m` for the position `ip`, the best so far `ml` bytes long: its
    /// length, or 0. One in the dictionary must start with 4 equal bytes.
    fn candidate(&self, ip: usize, m: usize, ml: usize, in_dict: bool, iend: usize) -> usize {
        let d = self.data;
        if in_dict {
            if rd32(d, m) == rd32(d, ip) {
                return count(d, ip + 4, m + 4, iend) + 4;
            }
        } else if rd32(d, m + ml - 3) == rd32(d, ip + ml - 3) {
            return count(d, ip, m, iend);
        }
        0
    }

    // Hash chain (`ZSTD_HcFindBestMatch`).

    fn chain_hash(&self, pos: usize, mls: u32) -> usize {
        hash(self.data, pos, self.p.hash_log, mls)
    }

    /// `ZSTD_insertAndFindFirstIndex_internal`.
    fn chain_insert(&mut self, ip: usize, mls: u32, skipping: bool) -> u32 {
        let mask = (1u32 << self.p.chain_log) - 1;
        let target = ip as u32 + self.w.off;
        let mut idx = self.w.next_to_update;
        while idx < target {
            let h = self.chain_hash(self.pos(idx), mls);
            self.chain[(idx & mask) as usize] = self.hash[h];
            self.hash[h] = idx;
            idx += 1;
            if skipping {
                break;
            }
        }
        self.w.next_to_update = target;
        self.hash[self.chain_hash(ip, mls)]
    }

    fn chain_search(&mut self, ip: usize, iend: usize, ext: bool) -> (usize, u32) {
        let chain_size = 1u32 << self.p.chain_log;
        let curr = ip as u32 + self.w.off;
        let low = self.lowest(curr, self.w.low_limit);
        let min_chain = curr.saturating_sub(chain_size);
        let mut attempts = 1u32 << self.p.search_log;
        let (mut ml, mut off) = (3usize, NO_OFFSET);
        let skipping = self.lazy_skipping && !self.v154;
        let mut idx = self.chain_insert(ip, self.mls, skipping);
        while idx >= low && attempts > 0 {
            let in_dict = ext && idx < self.w.dict_limit;
            let len = self.candidate(ip, self.pos(idx), ml, in_dict, iend);
            if len > ml {
                ml = len;
                off = curr - idx + 3;
                if ip + len == iend {
                    break;
                }
            }
            if idx <= min_chain {
                break;
            }
            idx = self.chain[(idx & (chain_size - 1)) as usize];
            attempts -= 1;
        }
        (ml, off)
    }

    // Rows (`ZSTD_RowFindBestMatch`).

    /// The hash of `pos`: its row's first entry, and its tag.
    fn row_hash(&self, pos: usize) -> (usize, u8) {
        let bits = self.p.hash_log - self.row_log + TAG_BITS;
        let h = hash(self.data, pos, bits, self.mls) as u32;
        (((h >> TAG_BITS) << self.row_log) as usize, h as u8)
    }

    /// `ZSTD_row_nextIndex`: where the row takes its next entry. 1.5.7 keeps the head in
    /// the first entry's tag.
    fn row_next(&mut self, row: usize) -> usize {
        let mask = (1u32 << self.row_log) - 1;
        let head = &mut self.heads[row >> self.row_log];
        let mut next = u32::from(*head).wrapping_sub(1) & mask;
        if !self.v154 && next == 0 {
            next = mask;
        }
        *head = next as u8;
        next as usize
    }

    fn row_insert(&mut self, idx: u32) {
        let (row, tag) = self.row_hash(self.pos(idx));
        let at = row + self.row_next(row);
        self.tags[at] = tag;
        self.hash[at] = idx;
    }

    /// `ZSTD_row_update_internal`: past a long match, only its first and last positions.
    fn row_update(&mut self, ip: usize, skip: bool) {
        let target = ip as u32 + self.w.off;
        let mut idx = self.w.next_to_update;
        if skip && target - idx > 384 {
            for i in idx..idx + 96 {
                self.row_insert(i);
            }
            idx = target - 32;
        }
        for i in idx..target {
            self.row_insert(i);
        }
        self.w.next_to_update = target;
    }

    fn row_search(&mut self, ip: usize, iend: usize, ext: bool) -> (usize, u32) {
        let curr = ip as u32 + self.w.off;
        let low = self.lowest(curr, self.w.low_limit);
        let entries = 1usize << self.row_log;
        let mask = entries - 1;
        let mut attempts = 1u32 << self.p.search_log.min(self.row_log);
        if self.lazy_skipping && !self.v154 {
            self.w.next_to_update = curr;
        } else {
            self.row_update(ip, true);
        }
        let (row, tag) = self.row_hash(ip);
        let head = usize::from(self.heads[row >> self.row_log]) & mask;
        let mut bits = tag_matches(&self.tags[row..row + entries], tag);
        if !self.v154 {
            // 1.5.7 keeps the head in the first entry.
            bits &= !1;
        }
        // From the head on, as `ZSTD_rotateRight_U64` orders them.
        let bits = if head == 0 {
            bits
        } else {
            let all = u64::MAX >> (64 - entries);
            ((bits >> head) | (bits << (entries - head))) & all
        };
        let mut found = [0u32; 64];
        let mut n = 0;
        let mut rest = bits;
        while rest != 0 && attempts > 0 {
            let at = (head + rest.trailing_zeros() as usize) & mask;
            rest &= rest - 1;
            let idx = self.hash[row + at];
            if idx < low {
                break;
            }
            found[n] = idx;
            n += 1;
            attempts -= 1;
        }
        // The position itself goes in.
        let at = row + self.row_next(row);
        self.tags[at] = tag;
        self.hash[at] = self.w.next_to_update;
        self.w.next_to_update += 1;
        let (mut ml, mut off) = (3usize, NO_OFFSET);
        for &idx in &found[..n] {
            let in_dict = ext && idx < self.w.dict_limit;
            let len = self.candidate(ip, self.pos(idx), ml, in_dict, iend);
            if len > ml {
                ml = len;
                off = curr - idx + 3;
                if ip + len == iend {
                    break;
                }
            }
        }
        (ml, off)
    }

    // Binary tree sorted lazily (`ZSTD_DUBT_findBestMatch`).

    fn set(&mut self, s: Slot, v: u32) {
        if let Some(i) = s {
            self.chain[i] = v;
        }
    }

    /// `ZSTD_updateDUBT`: positions up to `ip` go in unsorted, chained by hash.
    fn tree_update(&mut self, ip: usize) {
        let bt_mask = (1u32 << (self.p.chain_log - 1)) - 1;
        let target = ip as u32 + self.w.off;
        for idx in self.w.next_to_update..target {
            let h = self.chain_hash(self.pos(idx), self.mls);
            let at = 2 * (idx & bt_mask) as usize;
            self.chain[at] = self.hash[h];
            self.chain[at + 1] = UNSORTED;
            self.hash[h] = idx;
        }
        self.w.next_to_update = target;
    }

    /// `ZSTD_insertDUBT1`: sorts `curr`, already in the chain, into the tree.
    fn tree_insert(&mut self, curr: u32, iend: usize, mut compares: u32, bt_low: u32, ext: bool) {
        let d = self.data;
        let bt_mask = (1u32 << (self.p.chain_log - 1)) - 1;
        let dict_limit = self.w.dict_limit;
        let ip = self.pos(curr);
        // Within the dictionary, matches stop at its end.
        let iend = if curr >= dict_limit || !ext {
            iend
        } else {
            self.pos(dict_limit)
        };
        let (mut common_smaller, mut common_larger) = (0usize, 0usize);
        let mut smaller: Slot = Some(2 * (curr & bt_mask) as usize);
        let mut larger: Slot = Some(2 * (curr & bt_mask) as usize + 1);
        let mut match_index = self.chain[2 * (curr & bt_mask) as usize];
        let window_low = self.lowest(curr, self.w.low_limit);
        while compares > 0 && match_index > window_low {
            let next = 2 * (match_index & bt_mask) as usize;
            let mut len = common_smaller.min(common_larger);
            let m = self.pos(match_index);
            len += count(d, ip + len, m + len, iend);
            if ip + len == iend {
                break;
            }
            if d[m + len] < d[ip + len] {
                self.set(smaller, match_index);
                common_smaller = len;
                if match_index <= bt_low {
                    smaller = None;
                    break;
                }
                smaller = Some(next + 1);
                match_index = self.chain[next + 1];
            } else {
                self.set(larger, match_index);
                common_larger = len;
                if match_index <= bt_low {
                    larger = None;
                    break;
                }
                larger = Some(next);
                match_index = self.chain[next];
            }
            compares -= 1;
        }
        self.set(smaller, 0);
        self.set(larger, 0);
    }

    fn tree_search(&mut self, ip: usize, iend: usize, ext: bool) -> (usize, u32) {
        let curr = ip as u32 + self.w.off;
        if curr < self.w.next_to_update {
            return (0, NO_OFFSET);
        }
        self.tree_update(ip);
        let d = self.data;
        let bt_mask = (1u32 << (self.p.chain_log - 1)) - 1;
        let h = self.chain_hash(ip, self.mls);
        let window_low = self.lowest(curr, self.w.low_limit);
        let bt_low = curr.saturating_sub(bt_mask);
        let unsort_limit = bt_low.max(window_low);
        let mut compares = 1u32 << self.p.search_log;
        let mut candidates = compares;
        let mut previous = 0u32;
        // Reach the end of the unsorted candidates, chaining them back.
        let mut match_index = self.hash[h];
        loop {
            let at = 2 * (match_index & bt_mask) as usize;
            if !(match_index > unsort_limit && self.chain[at + 1] == UNSORTED && candidates > 1) {
                break;
            }
            self.chain[at + 1] = previous;
            previous = match_index;
            match_index = self.chain[at];
            candidates -= 1;
        }
        let at = 2 * (match_index & bt_mask) as usize;
        if match_index > unsort_limit && self.chain[at + 1] == UNSORTED {
            self.chain[at] = 0;
            self.chain[at + 1] = 0;
        }
        // Sort them, oldest first.
        let mut match_index = previous;
        while match_index != 0 {
            let next = self.chain[2 * (match_index & bt_mask) as usize + 1];
            self.tree_insert(match_index, iend, candidates, unsort_limit, ext);
            match_index = next;
            candidates += 1;
        }
        // The longest match. One from the dictionary goes on into the prefix.
        let (mut common_smaller, mut common_larger) = (0usize, 0usize);
        let mut smaller: Slot = Some(2 * (curr & bt_mask) as usize);
        let mut larger: Slot = Some(2 * (curr & bt_mask) as usize + 1);
        let mut match_end = curr + 8 + 1;
        let mut best = 0usize;
        let mut off = NO_OFFSET;
        let mut match_index = self.hash[h];
        self.hash[h] = curr;
        while compares > 0 && match_index > window_low {
            let next = 2 * (match_index & bt_mask) as usize;
            let mut len = common_smaller.min(common_larger);
            let m = self.pos(match_index);
            len += count(d, ip + len, m + len, iend);
            if len > best {
                if len as u32 > match_end - match_index {
                    match_end = match_index + len as u32;
                }
                if 4 * (len as i64 - best as i64) > highbit(curr - match_index + 1) - highbit(off) {
                    best = len;
                    off = curr - match_index + 3;
                }
                if ip + len == iend {
                    break;
                }
            }
            if d[m + len] < d[ip + len] {
                self.set(smaller, match_index);
                common_smaller = len;
                if match_index <= bt_low {
                    smaller = None;
                    break;
                }
                smaller = Some(next + 1);
                match_index = self.chain[next + 1];
            } else {
                self.set(larger, match_index);
                common_larger = len;
                if match_index <= bt_low {
                    larger = None;
                    break;
                }
                larger = Some(next);
                match_index = self.chain[next];
            }
            compares -= 1;
        }
        self.set(smaller, 0);
        self.set(larger, 0);
        self.w.next_to_update = match_end - 8;
        (best, off)
    }

    /// `ZSTD_searchMax`: the longest match at `ip`, its length and offset value, a length
    /// under 4 for none.
    fn search(&mut self, ip: usize, iend: usize, ext: bool) -> (usize, u32) {
        match self.method {
            Method::Chain => self.chain_search(ip, iend, ext),
            Method::Row => self.row_search(ip, iend, ext),
            Method::Tree => self.tree_search(ip, iend, ext),
        }
    }

    /// The point where the parser stops searching.
    fn ilimit(&self, end: usize) -> usize {
        let back = 8 + if self.method == Method::Row {
            ROW_CACHE
        } else {
            0
        };
        end.saturating_sub(back)
    }

    /// `ZSTD_compressBlock_lazy_generic` without a dictionary.
    fn no_dict(&mut self, start: usize, end: usize, rep: &mut [u32; 3], out: &mut Vec<Seq>) {
        let d = self.data;
        let off = self.w.off;
        let prefix_lowest_index = self.w.dict_limit;
        let prefix_lowest = self.pos(prefix_lowest_index);
        let ilimit = self.ilimit(end);
        let (mut o1, mut o2) = (rep[0], rep[1]);
        let (mut saved1, mut saved2) = (0u32, 0u32);
        let mut ip = start;
        let mut anchor = start;
        ip += usize::from(ip == prefix_lowest);
        {
            let curr = ip as u32 + off;
            let max_rep = curr - self.lowest(curr, self.w.dict_limit);
            if o2 > max_rep {
                saved2 = o2;
                o2 = 0;
            }
            if o1 > max_rep {
                saved1 = o1;
                o1 = 0;
            }
        }
        self.lazy_skipping = false;
        let rep_eq = |p: usize, o: u32| {
            o > 0
                && p.checked_sub(o as usize)
                    .is_some_and(|q| rd32(d, q) == rd32(d, p))
        };
        while ip < ilimit {
            let mut ml = 0usize;
            let mut off_base = 1u32;
            let mut mstart = ip + 1;
            if rep_eq(ip + 1, o1) {
                ml = count(d, ip + 5, ip + 5 - o1 as usize, end) + 4;
            }
            if !(ml > 0 && self.depth == 0) {
                let (ml2, ofb) = self.search(ip, end, false);
                if ml2 > ml {
                    ml = ml2;
                    mstart = ip;
                    off_base = ofb;
                }
                if ml < 4 {
                    let step = ((ip - anchor) >> SEARCH_STRENGTH) + 1;
                    ip += step;
                    self.lazy_skipping = step > LAZY_SKIPPING_STEP;
                    continue;
                }
                if self.depth >= 1 {
                    while ip < ilimit {
                        ip += 1;
                        if rep_eq(ip, o1) {
                            let ml_rep = count(d, ip + 4, ip + 4 - o1 as usize, end) + 4;
                            let gain2 = ml_rep as i64 * 3;
                            let gain1 = ml as i64 * 3 - highbit(off_base) + 1;
                            if gain2 > gain1 {
                                ml = ml_rep;
                                off_base = 1;
                                mstart = ip;
                            }
                        }
                        let (ml2, ofb) = self.search(ip, end, false);
                        let gain2 = ml2 as i64 * 4 - highbit(ofb);
                        let gain1 = ml as i64 * 4 - highbit(off_base) + 4;
                        if ml2 >= 4 && gain2 > gain1 {
                            ml = ml2;
                            off_base = ofb;
                            mstart = ip;
                            continue;
                        }
                        if self.depth == 2 && ip < ilimit {
                            ip += 1;
                            if rep_eq(ip, o1) {
                                let ml_rep = count(d, ip + 4, ip + 4 - o1 as usize, end) + 4;
                                let gain2 = ml_rep as i64 * 4;
                                let gain1 = ml as i64 * 4 - highbit(off_base) + 1;
                                if gain2 > gain1 {
                                    ml = ml_rep;
                                    off_base = 1;
                                    mstart = ip;
                                }
                            }
                            let (ml2, ofb) = self.search(ip, end, false);
                            let gain2 = ml2 as i64 * 4 - highbit(ofb);
                            let gain1 = ml as i64 * 4 - highbit(off_base) + 7;
                            if ml2 >= 4 && gain2 > gain1 {
                                ml = ml2;
                                off_base = ofb;
                                mstart = ip;
                                continue;
                            }
                        }
                        break;
                    }
                }
                if off_base > 3 {
                    let o = (off_base - 3) as usize;
                    while mstart > anchor
                        && mstart - o > prefix_lowest
                        && d[mstart - 1] == d[mstart - o - 1]
                    {
                        mstart -= 1;
                        ml += 1;
                    }
                    o2 = o1;
                    o1 = off_base - 3;
                }
            }
            // _storeSequence
            out.push(((mstart - anchor) as u32, off_base, ml as u32));
            ip = mstart + ml;
            anchor = ip;
            self.lazy_skipping = false;
            while ip <= ilimit && rep_eq(ip, o2) {
                let r = count(d, ip + 4, ip + 4 - o2 as usize, end) + 4;
                core::mem::swap(&mut o1, &mut o2);
                out.push((0, 1, r as u32));
                ip += r;
                anchor = ip;
            }
        }
        if saved1 != 0 && o1 != 0 {
            saved2 = saved1;
        }
        rep[0] = if o1 != 0 { o1 } else { saved1 };
        rep[1] = if o2 != 0 { o2 } else { saved2 };
    }

    /// `ZSTD_compressBlock_lazy_extDict_generic`: the content before the prefix is its own
    /// segment, contiguous with the prefix in the content.
    fn ext_dict(&mut self, start: usize, end: usize, rep: &mut [u32; 3], out: &mut Vec<Seq>) {
        let d = self.data;
        let off = self.w.off;
        let dict_limit = self.w.dict_limit;
        let prefix_start = self.pos(dict_limit);
        let ilimit = self.ilimit(end);
        let (mut o1, mut o2) = (rep[0], rep[1]);
        let mut ip = start;
        let mut anchor = start;
        self.lazy_skipping = false;
        ip += usize::from(ip == prefix_start);
        // A repeated offset that reaches no further than the window, without straddling
        // the dictionary's end.
        let rep_eq = |this: &Self, p: usize, o: u32| {
            let curr = p as u32 + off;
            let rep_index = curr.wrapping_sub(o);
            let low = this.lowest(curr, this.w.low_limit);
            (dict_limit - 1).wrapping_sub(rep_index) >= 3
                && o <= curr - low
                && rd32(d, (rep_index - off) as usize) == rd32(d, p)
        };
        while ip < ilimit {
            let mut ml = 0usize;
            let mut off_base = 1u32;
            let mut mstart = ip + 1;
            if rep_eq(self, ip + 1, o1) {
                ml = count(d, ip + 5, ip + 5 - o1 as usize, end) + 4;
            }
            if !(ml > 0 && self.depth == 0) {
                let (ml2, ofb) = self.search(ip, end, true);
                if ml2 > ml {
                    ml = ml2;
                    mstart = ip;
                    off_base = ofb;
                }
                if ml < 4 {
                    let step = (ip - anchor) >> SEARCH_STRENGTH;
                    ip += step + 1;
                    self.lazy_skipping = step > LAZY_SKIPPING_STEP;
                    continue;
                }
                if self.depth >= 1 {
                    while ip < ilimit {
                        ip += 1;
                        if rep_eq(self, ip, o1) {
                            let ml_rep = count(d, ip + 4, ip + 4 - o1 as usize, end) + 4;
                            let gain2 = ml_rep as i64 * 3;
                            let gain1 = ml as i64 * 3 - highbit(off_base) + 1;
                            if gain2 > gain1 {
                                ml = ml_rep;
                                off_base = 1;
                                mstart = ip;
                            }
                        }
                        let (ml2, ofb) = self.search(ip, end, true);
                        let gain2 = ml2 as i64 * 4 - highbit(ofb);
                        let gain1 = ml as i64 * 4 - highbit(off_base) + 4;
                        if ml2 >= 4 && gain2 > gain1 {
                            ml = ml2;
                            off_base = ofb;
                            mstart = ip;
                            continue;
                        }
                        if self.depth == 2 && ip < ilimit {
                            ip += 1;
                            if rep_eq(self, ip, o1) {
                                let ml_rep = count(d, ip + 4, ip + 4 - o1 as usize, end) + 4;
                                let gain2 = ml_rep as i64 * 4;
                                let gain1 = ml as i64 * 4 - highbit(off_base) + 1;
                                if gain2 > gain1 {
                                    ml = ml_rep;
                                    off_base = 1;
                                    mstart = ip;
                                }
                            }
                            let (ml2, ofb) = self.search(ip, end, true);
                            let gain2 = ml2 as i64 * 4 - highbit(ofb);
                            let gain1 = ml as i64 * 4 - highbit(off_base) + 7;
                            if ml2 >= 4 && gain2 > gain1 {
                                ml = ml2;
                                off_base = ofb;
                                mstart = ip;
                                continue;
                            }
                        }
                        break;
                    }
                }
                if off_base > 3 {
                    let o = off_base - 3;
                    let match_index = mstart as u32 + off - o;
                    let m_start = if match_index < dict_limit {
                        self.pos(self.w.low_limit)
                    } else {
                        prefix_start
                    };
                    let mut m = (match_index - off) as usize;
                    while mstart > anchor && m > m_start && d[mstart - 1] == d[m - 1] {
                        mstart -= 1;
                        m -= 1;
                        ml += 1;
                    }
                    o2 = o1;
                    o1 = o;
                }
            }
            out.push(((mstart - anchor) as u32, off_base, ml as u32));
            ip = mstart + ml;
            anchor = ip;
            self.lazy_skipping = false;
            while ip <= ilimit && rep_eq(self, ip, o2) {
                let r = count(d, ip + 4, ip + 4 - o2 as usize, end) + 4;
                core::mem::swap(&mut o1, &mut o2);
                out.push((0, 1, r as u32));
                ip += r;
                anchor = ip;
            }
        }
        rep[0] = o1;
        rep[1] = o2;
    }
}

impl Finder for Lazy<'_> {
    fn window(&mut self) -> &mut Window {
        &mut self.w
    }

    /// `ZSTD_loadDictionaryContent`.
    fn load(&mut self, prefix: usize) {
        let target = prefix - HASH_READ_SIZE as usize;
        match self.method {
            Method::Row => self.row_update(target, false),
            Method::Chain => {
                let mls = self.p.min_match;
                self.chain_insert(target, mls, false);
            }
            Method::Tree => crate::opt::update_tree(
                self.data,
                &mut self.w,
                &self.p,
                &mut self.hash,
                &mut self.chain,
                target,
                prefix,
            ),
        }
    }

    fn block(&mut self, start: usize, end: usize, rep: &mut [u32; 3], mode: DictMode) -> Vec<Seq> {
        let mut out = Vec::new();
        match mode {
            DictMode::NoDict => self.no_dict(start, end, rep, &mut out),
            DictMode::ExtDict => self.ext_dict(start, end, rep, &mut out),
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::tag_matches;

    #[test]
    fn tag_matches_marks_equal_tags() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for entries in [16, 32, 64] {
            for _ in 0..1000 {
                let row: Vec<u8> = (0..entries)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        // Few tags, so rows hold many equal ones, and 0x80 next to 0.
                        [0, 1, 0x7F, 0x80, 0xFF][(x % 5) as usize]
                    })
                    .collect();
                for tag in [0, 1, 0x7F, 0x80, 0xFF] {
                    let want = (0..entries).fold(0u64, |b, i| b | u64::from(row[i] == tag) << i);
                    assert_eq!(tag_matches(&row, tag), want);
                }
            }
        }
    }
}
