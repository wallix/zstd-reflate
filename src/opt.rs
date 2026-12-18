//! Predict the matches and positions that libzstd's optimal parser chooses for a
//! block (`zstd_opt.c`, 1.5.4 and 1.5.7).
//!
//! If the first block exceeds 8 bytes, `btultra2` parses it twice. The first pass
//! collects statistics for the second. The splitter and entropy coder then decide
//! how to write the sequences the parser chose.

// Translated from zstd_opt.c and zstd_compress.c of libzstd 1.5.4 and 1.6.0 and reduced
// to the parse; the library's license, under which this file is used, follows.
//
//   BSD License
//
//   For Zstandard software
//
//   Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
//
//   Redistribution and use in source and binary forms, with or without modification,
//   are permitted provided that the following conditions are met:
//
//    * Redistributions of source code must retain the above copyright notice, this
//      list of conditions and the following disclaimer.
//
//    * Redistributions in binary form must reproduce the above copyright notice,
//      this list of conditions and the following disclaimer in the documentation
//      and/or other materials provided with the distribution.
//
//    * Neither the name Facebook, nor Meta, nor the names of its contributors may
//      be used to endorse or promote products derived from this software without
//      specific prior written permission.
//
//   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
//   ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
//   WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
//   DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
//   ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
//   (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
//   LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
//   ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
//   (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
//   SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use crate::params::{Params, Release};
use crate::window::{
    BLOCK, DictMode, Finder, HASH_READ_SIZE, START, Seq, Window, count, hash, hash3, new_rep,
};

const OPT_NUM: usize = 1 << 12;
const OPT_SIZE: usize = OPT_NUM + 3;
const MAX_PRICE: i32 = 1 << 30;
const PREDEF_THRESHOLD: usize = 8;
const LITFREQ_ADD: u32 = 2;
const BITCOST: u32 = 256;
const MINMATCH: u32 = 3;
const HASHLOG3_MAX: u32 = 17;

const MAX_LIT: usize = 255;
const MAX_LL: usize = 35;
const MAX_ML: usize = 52;
const MAX_OFF: usize = 31;

#[rustfmt::skip]
const LL_BITS: [u32; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
#[rustfmt::skip]
const ML_BITS: [u32; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
#[rustfmt::skip]
const LL_CODE: [u8; 64] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20,
    20, 20, 21, 21, 21, 21, 22, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 23, 23, 23, 23, 23, 24, 24,
    24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
];
#[rustfmt::skip]
const ML_CODE: [u8; 128] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31, 32, 32, 33, 33, 34, 34, 35, 35, 36, 36, 36, 36, 37, 37, 37, 37, 38, 38,
    38, 38, 38, 38, 38, 38, 39, 39, 39, 39, 39, 39, 39, 39, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40,
    40, 40, 40, 40, 40, 40, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 42, 42,
    42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
    42, 42, 42, 42, 42, 42,
];

fn highbit(v: u32) -> u32 {
    31 - (v | 1).leading_zeros()
}

fn ll_code(ll: u32) -> usize {
    if ll > 63 {
        (highbit(ll) + 19) as usize
    } else {
        usize::from(LL_CODE[ll as usize])
    }
}

fn ml_code(ml_base: u32) -> usize {
    if ml_base > 127 {
        (highbit(ml_base) + 36) as usize
    } else {
        usize::from(ML_CODE[ml_base as usize])
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PriceType {
    Dynamic,
    Predef,
}

struct Stats {
    lit: [u32; MAX_LIT + 1],
    ll: [u32; MAX_LL + 1],
    ml: [u32; MAX_ML + 1],
    off: [u32; MAX_OFF + 1],
    lit_sum: u32,
    ll_sum: u32,
    ml_sum: u32,
    off_sum: u32,
    lit_base: u32,
    ll_base: u32,
    ml_base: u32,
    off_base: u32,
    price_type: PriceType,
    opt_level: u32,
}

fn sum(t: &[u32]) -> u32 {
    t.iter().fold(0u32, |a, &b| a.wrapping_add(b))
}

fn downscale(t: &mut [u32], shift: u32, base1: bool) -> u32 {
    let mut s = 0u32;
    for v in t.iter_mut() {
        let base = if base1 { 1 } else { u32::from(*v > 0) };
        *v = base + (*v >> shift);
        s = s.wrapping_add(*v);
    }
    s
}

fn scale(t: &mut [u32], log_target: u32) -> u32 {
    let prev = sum(t);
    let factor = prev >> log_target;
    if factor <= 1 {
        return prev;
    }
    downscale(t, highbit(factor), true)
}

impl Stats {
    fn new(opt_level: u32) -> Self {
        Stats {
            lit: [0; MAX_LIT + 1],
            ll: [0; MAX_LL + 1],
            ml: [0; MAX_ML + 1],
            off: [0; MAX_OFF + 1],
            lit_sum: 0,
            ll_sum: 0,
            ml_sum: 0,
            off_sum: 0,
            lit_base: 0,
            ll_base: 0,
            ml_base: 0,
            off_base: 0,
            price_type: PriceType::Dynamic,
            opt_level,
        }
    }

    fn weight(&self, stat: u32) -> u32 {
        let stat = stat.wrapping_add(1);
        let hb = highbit(stat);
        if self.opt_level > 0 {
            hb * BITCOST + ((stat << 8) >> hb)
        } else {
            hb * BITCOST
        }
    }

    fn set_base_prices(&mut self) {
        self.lit_base = self.weight(self.lit_sum);
        self.ll_base = self.weight(self.ll_sum);
        self.ml_base = self.weight(self.ml_sum);
        self.off_base = self.weight(self.off_sum);
    }

    fn rescale(&mut self, src: &[u8]) {
        self.price_type = PriceType::Dynamic;
        if self.ll_sum == 0 {
            if src.len() <= PREDEF_THRESHOLD {
                self.price_type = PriceType::Predef;
            }
            self.lit = [0; MAX_LIT + 1];
            for &b in src {
                self.lit[usize::from(b)] += 1;
            }
            self.lit_sum = downscale(&mut self.lit, 8, false);
            self.ll = [1; MAX_LL + 1];
            self.ll[0] = 4;
            self.ll[1] = 2;
            self.ll_sum = sum(&self.ll);
            self.ml = [1; MAX_ML + 1];
            self.ml_sum = (MAX_ML + 1) as u32;
            self.off = [
                6, 2, 1, 1, 2, 3, 4, 4, 4, 3, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1,
            ];
            self.off_sum = sum(&self.off);
        } else {
            self.lit_sum = scale(&mut self.lit, 12);
            self.ll_sum = scale(&mut self.ll, 11);
            self.ml_sum = scale(&mut self.ml, 11);
            self.off_sum = scale(&mut self.off, 11);
        }
        self.set_base_prices();
    }

    fn lit_price(&self, b: u8) -> u32 {
        if self.price_type == PriceType::Predef {
            return 6 * BITCOST;
        }
        let max = self.lit_base.wrapping_sub(BITCOST);
        let p = self.weight(self.lit[usize::from(b)]).min(max);
        self.lit_base.wrapping_sub(p)
    }

    fn ll_price(&self, ll: u32) -> u32 {
        if self.price_type == PriceType::Predef {
            return self.weight(ll);
        }
        if ll as usize == BLOCK {
            return BITCOST + self.ll_price(ll - 1);
        }
        let c = ll_code(ll);
        (LL_BITS[c] * BITCOST)
            .wrapping_add(self.ll_base)
            .wrapping_sub(self.weight(self.ll[c]))
    }

    fn match_price(&self, off_base: u32, ml: u32) -> u32 {
        let off_code = highbit(off_base);
        let ml_base = ml - MINMATCH;
        if self.price_type == PriceType::Predef {
            return self.weight(ml_base).wrapping_add((16 + off_code) * BITCOST);
        }
        let mut price = (off_code * BITCOST)
            .wrapping_add(self.off_base)
            .wrapping_sub(self.weight(self.off[off_code as usize]));
        if self.opt_level < 2 && off_code >= 20 {
            price = price.wrapping_add((off_code - 19) * 2 * BITCOST);
        }
        let c = ml_code(ml_base);
        price = price
            .wrapping_add(ML_BITS[c] * BITCOST)
            .wrapping_add(self.ml_base)
            .wrapping_sub(self.weight(self.ml[c]));
        price.wrapping_add(BITCOST / 5)
    }

    fn update(&mut self, lits: &[u8], off_base: u32, ml: u32) {
        for &b in lits {
            self.lit[usize::from(b)] += LITFREQ_ADD;
        }
        self.lit_sum = self.lit_sum.wrapping_add(lits.len() as u32 * LITFREQ_ADD);
        self.ll[ll_code(lits.len() as u32)] += 1;
        self.ll_sum += 1;
        self.off[highbit(off_base) as usize] += 1;
        self.off_sum += 1;
        self.ml[ml_code(ml - MINMATCH)] += 1;
        self.ml_sum += 1;
    }
}

#[derive(Clone, Copy, Default)]
struct Opt {
    price: i32,
    off: u32,
    mlen: u32,
    litlen: u32,
    rep: [u32; 3],
}

/// The library's match state: tables, window bounds, all in its index space.
pub(crate) struct Ms<'a> {
    data: &'a [u8],
    w: Window,
    p: Params,
    hash: Vec<u32>,
    bt: Vec<u32>,
    hash3: Vec<u32>,
    hash_log3: u32,
    stats: Stats,
}

/// A slot of the binary tree, or none (the library's `dummy32`).
type Slot = Option<usize>;

impl Ms<'_> {
    fn pos(&self, idx: u32) -> usize {
        (idx - self.w.off) as usize
    }

    fn lowest(&self, curr: u32) -> u32 {
        let max = 1u32 << self.p.window_log;
        if curr.wrapping_sub(self.w.low_limit) > max {
            curr - max
        } else {
            self.w.low_limit
        }
    }

    fn set(&mut self, s: Slot, v: u32) {
        if let Some(i) = s {
            self.bt[i] = v;
        }
    }

    fn update_tree(&mut self, ip: usize, iend: usize) {
        update_tree(
            self.data,
            &mut self.w,
            &self.p,
            &mut self.hash,
            &mut self.bt,
            ip,
            iend,
        );
    }

    fn first_hash3(&mut self, next3: &mut u32, ip: usize) -> u32 {
        let target = ip as u32 + self.w.off;
        let mut idx = *next3;
        while idx < target {
            let p = self.pos(idx);
            self.hash3[hash3(self.data, p, self.hash_log3)] = idx;
            idx += 1;
        }
        *next3 = target;
        self.hash3[hash3(self.data, ip, self.hash_log3)]
    }

    /// `ZSTD_btGetAllMatches`: the matches at `ip`, each longer than the one before.
    #[allow(clippy::too_many_arguments)]
    fn all_matches(
        &mut self,
        out: &mut Vec<(u32, u32)>,
        next3: &mut u32,
        ip: usize,
        ilim: usize,
        rep: &[u32; 3],
        ll0: u32,
        mode: DictMode,
    ) {
        out.clear();
        let curr = ip as u32 + self.w.off;
        if curr < self.w.next_to_update {
            return;
        }
        self.update_tree(ip, ilim);
        let d = self.data;
        let p = self.p;
        let sufficient = p.target_length.min(OPT_NUM as u32 - 1) as usize;
        let mls = p.min_match.clamp(3, 6);
        let min_match = if mls == 3 { 3 } else { 4 };
        let h = hash(d, ip, p.hash_log, mls);
        let mut match_index = self.hash[h];
        let bt_mask = (1u32 << (p.chain_log - 1)) - 1;
        let (mut common_smaller, mut common_larger) = (0usize, 0usize);
        let dict_limit = self.w.dict_limit;
        let bt_low = curr.saturating_sub(bt_mask);
        let window_low = self.lowest(curr);
        let match_low = if window_low != 0 { window_low } else { 1 };
        let mut smaller: Slot = Some(2 * (curr & bt_mask) as usize);
        let mut larger: Slot = Some(2 * (curr & bt_mask) as usize + 1);
        let mut match_end = curr + 8 + 1;
        let mut compares = 1u32 << p.search_log;
        let mut best = min_match as usize - 1;
        let same =
            |a: usize, b: usize, n: u32| (0..n as usize).all(|i| d.get(a + i) == d.get(b + i));

        for rep_code in ll0..3 + ll0 {
            let rep_off = if rep_code == 3 {
                rep[0].wrapping_sub(1)
            } else {
                rep[rep_code as usize]
            };
            let rep_index = curr.wrapping_sub(rep_off);
            let mut rep_len = 0usize;
            if rep_off.wrapping_sub(1) < curr - dict_limit {
                if rep_index >= window_low && same(ip, ip - rep_off as usize, min_match) {
                    rep_len = count(
                        d,
                        ip + min_match as usize,
                        ip + min_match as usize - rep_off as usize,
                        ilim,
                    ) + min_match as usize;
                }
            } else if mode == DictMode::ExtDict
                && rep_off.wrapping_sub(1) < curr - window_low
                && (dict_limit.wrapping_sub(1).wrapping_sub(rep_index)) >= 3
                && same(ip, self.pos(rep_index), min_match)
            {
                let m = self.pos(rep_index);
                rep_len = count(d, ip + min_match as usize, m + min_match as usize, ilim)
                    + min_match as usize;
            }
            if rep_len > best {
                best = rep_len;
                out.push((rep_code - ll0 + 1, rep_len as u32));
                if rep_len > sufficient || ip + rep_len == ilim {
                    return;
                }
            }
        }

        if mls == 3 && best < 3 {
            let index3 = self.first_hash3(next3, ip);
            if index3 >= match_low && curr - index3 < (1 << 18) {
                let len = count(d, ip, self.pos(index3), ilim);
                if len >= 3 {
                    best = len;
                    out.clear();
                    out.push((curr - index3 + 3, len as u32));
                    if len > sufficient || ip + len == ilim {
                        self.w.next_to_update = curr + 1;
                        return;
                    }
                }
            }
        }

        self.hash[h] = curr;
        while compares > 0 && match_index >= match_low {
            let next = 2 * (match_index & bt_mask) as usize;
            let mut len = common_smaller.min(common_larger);
            let m = self.pos(match_index);
            len += count(d, ip + len, m + len, ilim);
            if len > best {
                if len as u32 > match_end - match_index {
                    match_end = match_index + len as u32;
                }
                best = len;
                out.push((curr - match_index + 3, len as u32));
                if len > OPT_NUM || ip + len == ilim {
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
                match_index = self.bt[next + 1];
            } else {
                self.set(larger, match_index);
                common_larger = len;
                if match_index <= bt_low {
                    larger = None;
                    break;
                }
                larger = Some(next);
                match_index = self.bt[next];
            }
            compares -= 1;
        }
        self.set(smaller, 0);
        self.set(larger, 0);
        self.w.next_to_update = match_end - 8;
    }
}

/// `ZSTD_compressBlock_opt_generic` on `[start, end)`: its sequences.
fn parse_block(
    ms: &mut Ms,
    start: usize,
    end: usize,
    rep: &mut [u32; 3],
    mode: DictMode,
    out: &mut Vec<Seq>,
) {
    match ms.p.release {
        Release::V1_5_4 => parse_block_154(ms, start, end, rep, mode, out),
        Release::V1_5_7 => parse_block_157(ms, start, end, rep, mode, out),
    }
}

/// `ZSTD_compressBlock_opt_generic` of 1.5.4 on `[start, end)`: its sequences. Each
/// entry of the price table holds the sequence that ends there, its literals counted
/// from the start of the run.
fn parse_block_154(
    ms: &mut Ms,
    start: usize,
    end: usize,
    rep: &mut [u32; 3],
    mode: DictMode,
    out: &mut Vec<Seq>,
) {
    let d = ms.data;
    let p = ms.p;
    let sufficient = p.target_length.min(OPT_NUM as u32 - 1);
    let min_match = if p.min_match == 3 { 3 } else { 4 };
    let mut next3 = ms.w.next_to_update;
    let mut opt = vec![Opt::default(); OPT_SIZE + 1];
    let mut matches: Vec<(u32, u32)> = Vec::with_capacity(OPT_SIZE);
    let ilimit = end.saturating_sub(8);
    let mut ip = start;
    let mut anchor = start;
    let total = |o: &Opt| (o.litlen + o.mlen) as usize;

    ms.stats.rescale(&d[start..end]);
    if ip as u32 + ms.w.off == ms.w.dict_limit {
        ip += 1;
    }

    macro_rules! lit_price {
        ($p:expr) => {
            ms.stats.lit_price(d[$p]) as i32
        };
    }
    macro_rules! ll_price {
        ($l:expr) => {
            ms.stats.ll_price($l) as i32
        };
    }

    while ip < ilimit {
        let mut cur: usize;
        let last: Opt;
        'search: {
            let litlen = (ip - anchor) as u32;
            let ll0 = u32::from(litlen == 0);
            ms.all_matches(&mut matches, &mut next3, ip, end, rep, ll0, mode);
            if matches.is_empty() {
                ip += 1;
                cur = usize::MAX;
                last = Opt::default();
                break 'search;
            }
            opt[0].rep = *rep;
            opt[0].mlen = 0;
            opt[0].litlen = litlen;
            opt[0].price = ll_price!(litlen);
            let (max_off, max_ml) = matches[matches.len() - 1];
            if max_ml > sufficient {
                last = Opt {
                    litlen,
                    mlen: max_ml,
                    off: max_off,
                    ..Opt::default()
                };
                cur = 0;
                break 'search;
            }
            let literals_price = opt[0].price.wrapping_add(ll_price!(0));
            let mut pos = 1usize;
            while pos < min_match {
                opt[pos].price = MAX_PRICE;
                pos += 1;
            }
            for &(off, len) in matches.iter() {
                while pos <= len as usize {
                    let mp = ms.stats.match_price(off, pos as u32) as i32;
                    opt[pos].mlen = pos as u32;
                    opt[pos].off = off;
                    opt[pos].litlen = litlen;
                    opt[pos].price = literals_price.wrapping_add(mp);
                    pos += 1;
                }
            }
            let mut last_pos = pos - 1;

            cur = 1;
            while cur <= last_pos {
                let inr = ip + cur;
                {
                    let litlen = if opt[cur - 1].mlen == 0 {
                        opt[cur - 1].litlen + 1
                    } else {
                        1
                    };
                    let price = opt[cur - 1].price + lit_price!(ip + cur - 1) + ll_price!(litlen)
                        - ll_price!(litlen - 1);
                    if price <= opt[cur].price {
                        opt[cur].mlen = 0;
                        opt[cur].off = 0;
                        opt[cur].litlen = litlen;
                        opt[cur].price = price;
                    }
                }
                opt[cur].rep = if opt[cur].mlen != 0 {
                    let prev = cur - opt[cur].mlen as usize;
                    new_rep(opt[prev].rep, opt[cur].off, opt[cur].litlen == 0)
                } else {
                    opt[cur - 1].rep
                };
                if inr > ilimit {
                    cur += 1;
                    continue;
                }
                if cur == last_pos {
                    break;
                }
                if p.opt_level() == 0 && opt[cur + 1].price <= opt[cur].price + (BITCOST as i32 / 2)
                {
                    cur += 1;
                    continue;
                }
                let ll0 = u32::from(opt[cur].mlen != 0);
                let litlen = if opt[cur].mlen == 0 {
                    opt[cur].litlen
                } else {
                    0
                };
                let base_price = opt[cur].price.wrapping_add(ll_price!(0));
                let cur_rep = opt[cur].rep;
                ms.all_matches(&mut matches, &mut next3, inr, end, &cur_rep, ll0, mode);
                if matches.is_empty() {
                    cur += 1;
                    continue;
                }
                let (lo, longest) = matches[matches.len() - 1];
                if longest > sufficient || cur + longest as usize >= OPT_NUM {
                    last = Opt {
                        mlen: longest,
                        off: lo,
                        litlen,
                        ..Opt::default()
                    };
                    // The sequence may start before `ip`: then it is the first one.
                    if opt[cur].mlen == 0 {
                        cur = cur.wrapping_sub(opt[cur].litlen as usize);
                    }
                    if cur > OPT_NUM {
                        cur = 0;
                    }
                    break 'search;
                }
                for (n, &(off, last_ml)) in matches.iter().enumerate() {
                    let start_ml = if n > 0 {
                        matches[n - 1].1 + 1
                    } else {
                        min_match as u32
                    };
                    let mut mlen = last_ml;
                    while mlen >= start_ml {
                        let pos = cur + mlen as usize;
                        let price = base_price + ms.stats.match_price(off, mlen) as i32;
                        if pos > last_pos || price < opt[pos].price {
                            while last_pos < pos {
                                opt[last_pos + 1].price = MAX_PRICE;
                                last_pos += 1;
                            }
                            opt[pos].mlen = mlen;
                            opt[pos].off = off;
                            opt[pos].litlen = litlen;
                            opt[pos].price = price;
                        } else if p.opt_level() == 0 {
                            break;
                        }
                        mlen -= 1;
                    }
                }
                cur += 1;
            }
            last = opt[last_pos];
            cur = last_pos.saturating_sub(total(&last));
        }
        if cur == usize::MAX {
            continue;
        }

        // _shortestPath
        *rep = if last.mlen != 0 {
            new_rep(opt[cur].rep, last.off, last.litlen == 0)
        } else {
            opt[cur].rep
        };
        let store_end = cur + 1;
        let mut store_start = store_end;
        let mut seq_pos = cur;
        opt[store_end] = last;
        while seq_pos > 0 {
            let back = total(&opt[seq_pos]);
            store_start -= 1;
            opt[store_start] = opt[seq_pos];
            seq_pos = seq_pos.saturating_sub(back);
        }
        for o in &opt[store_start..=store_end] {
            let (llen, mlen, off) = (o.litlen, o.mlen, o.off);
            if mlen == 0 {
                ip = anchor + llen as usize;
                continue;
            }
            ms.stats
                .update(&d[anchor..anchor + llen as usize], off, mlen);
            out.push((llen, off, mlen));
            anchor += (llen + mlen) as usize;
            ip = anchor;
        }
        ms.stats.set_base_prices();
    }
}

/// `ZSTD_compressBlock_opt_generic` of 1.5.7 on `[start, end)`: its sequences.
fn parse_block_157(
    ms: &mut Ms,
    start: usize,
    end: usize,
    rep: &mut [u32; 3],
    mode: DictMode,
    out: &mut Vec<Seq>,
) {
    let d = ms.data;
    let p = ms.p;
    let sufficient = p.target_length.min(OPT_NUM as u32 - 1);
    let min_match = if p.min_match == 3 { 3 } else { 4 };
    let mut next3 = ms.w.next_to_update;
    let mut opt = vec![Opt::default(); OPT_SIZE + 1];
    let mut matches: Vec<(u32, u32)> = Vec::with_capacity(OPT_SIZE);
    let ilimit = end.saturating_sub(8);
    let mut ip = start;
    let mut anchor = start;

    ms.stats.rescale(&d[start..end]);
    if ip as u32 + ms.w.off == ms.w.dict_limit {
        ip += 1;
    }

    macro_rules! lit_price {
        ($p:expr) => {
            ms.stats.lit_price(d[$p]) as i32
        };
    }
    macro_rules! ll_price {
        ($l:expr) => {
            ms.stats.ll_price($l) as i32
        };
    }
    macro_rules! ll_inc {
        ($l:expr) => {
            ll_price!($l) - ll_price!($l - 1)
        };
    }

    while ip < ilimit {
        let mut cur: usize;
        let mut last_pos: usize;
        let mut last = Opt::default();
        'search: {
            let litlen = (ip - anchor) as u32;
            let ll0 = u32::from(litlen == 0);
            ms.all_matches(&mut matches, &mut next3, ip, end, rep, ll0, mode);
            if matches.is_empty() {
                ip += 1;
                // `continue` of the library's loop.
                cur = usize::MAX;
                last_pos = 0;
                break 'search;
            }
            opt[0].mlen = 0;
            opt[0].litlen = litlen;
            opt[0].price = ll_price!(litlen);
            opt[0].rep = *rep;
            let (max_off, max_ml) = matches[matches.len() - 1];
            if max_ml > sufficient {
                last = Opt {
                    litlen: 0,
                    mlen: max_ml,
                    off: max_off,
                    ..Opt::default()
                };
                cur = 0;
                last_pos = max_ml as usize;
                break 'search;
            }
            let mut pos = 1usize;
            while pos < min_match {
                opt[pos].price = MAX_PRICE;
                opt[pos].mlen = 0;
                opt[pos].litlen = litlen + pos as u32;
                pos += 1;
            }
            for &(off, len) in matches.iter() {
                while pos <= len as usize {
                    let mp = ms.stats.match_price(off, pos as u32) as i32;
                    opt[pos].mlen = pos as u32;
                    opt[pos].off = off;
                    opt[pos].litlen = 0;
                    opt[pos].price = opt[0].price + mp + ll_price!(0);
                    pos += 1;
                }
            }
            last_pos = pos - 1;
            opt[pos].price = MAX_PRICE;

            cur = 1;
            while cur <= last_pos {
                let inr = ip + cur;
                {
                    let litlen = opt[cur - 1].litlen + 1;
                    let price = opt[cur - 1].price + lit_price!(ip + cur - 1) + ll_inc!(litlen);
                    if price <= opt[cur].price {
                        let prev_match = opt[cur];
                        opt[cur] = opt[cur - 1];
                        opt[cur].litlen = litlen;
                        opt[cur].price = price;
                        if p.opt_level() >= 1
                            && prev_match.litlen == 0
                            && ll_inc!(1) < 0
                            && ip + cur < end
                        {
                            let with1 = prev_match.price + lit_price!(ip + cur) + ll_inc!(1);
                            let with_more = price + lit_price!(ip + cur) + ll_inc!(litlen + 1);
                            if with1 < with_more && with1 < opt[cur + 1].price {
                                let prev = cur - prev_match.mlen as usize;
                                let reps =
                                    new_rep(opt[prev].rep, prev_match.off, opt[prev].litlen == 0);
                                opt[cur + 1] = prev_match;
                                opt[cur + 1].rep = reps;
                                opt[cur + 1].litlen = 1;
                                opt[cur + 1].price = with1;
                                if last_pos < cur + 1 {
                                    last_pos = cur + 1;
                                }
                            }
                        }
                    }
                }
                if opt[cur].litlen == 0 {
                    let prev = cur - opt[cur].mlen as usize;
                    opt[cur].rep = new_rep(opt[prev].rep, opt[cur].off, opt[prev].litlen == 0);
                }
                if inr > ilimit {
                    cur += 1;
                    continue;
                }
                if cur == last_pos {
                    break;
                }
                if p.opt_level() == 0 && opt[cur + 1].price <= opt[cur].price + (BITCOST as i32 / 2)
                {
                    cur += 1;
                    continue;
                }
                let ll0 = u32::from(opt[cur].litlen == 0);
                let base_price = opt[cur].price + ll_price!(0);
                let cur_rep = opt[cur].rep;
                ms.all_matches(&mut matches, &mut next3, inr, end, &cur_rep, ll0, mode);
                if matches.is_empty() {
                    cur += 1;
                    continue;
                }
                let (lo, longest) = matches[matches.len() - 1];
                if longest > sufficient
                    || cur + longest as usize >= OPT_NUM
                    || ip + cur + longest as usize >= end
                {
                    last = Opt {
                        mlen: longest,
                        off: lo,
                        litlen: 0,
                        ..Opt::default()
                    };
                    last_pos = cur + longest as usize;
                    break 'search;
                }
                for (n, &(off, last_ml)) in matches.iter().enumerate() {
                    let start_ml = if n > 0 {
                        matches[n - 1].1 + 1
                    } else {
                        min_match as u32
                    };
                    let mut mlen = last_ml;
                    while mlen >= start_ml {
                        let pos = cur + mlen as usize;
                        let price = base_price + ms.stats.match_price(off, mlen) as i32;
                        if pos > last_pos || price < opt[pos].price {
                            while last_pos < pos {
                                last_pos += 1;
                                opt[last_pos].price = MAX_PRICE;
                                opt[last_pos].litlen = 1;
                            }
                            opt[pos].mlen = mlen;
                            opt[pos].off = off;
                            opt[pos].litlen = 0;
                            opt[pos].price = price;
                        } else if p.opt_level() == 0 {
                            break;
                        }
                        mlen -= 1;
                    }
                }
                opt[last_pos + 1].price = MAX_PRICE;
                cur += 1;
            }
            last = opt[last_pos];
            cur = last_pos - last.mlen as usize;
        }
        if cur == usize::MAX {
            continue;
        }

        // _shortestPath
        if last.mlen == 0 {
            ip += last_pos;
            continue;
        }
        if last.litlen == 0 {
            *rep = new_rep(opt[cur].rep, last.off, opt[cur].litlen == 0);
        } else {
            *rep = last.rep;
            cur -= last.litlen as usize;
        }
        let store_end = cur + 2;
        let mut store_start = store_end;
        let mut stretch = cur;
        opt[store_end] = last;
        loop {
            let next = opt[stretch];
            opt[store_start].litlen = next.litlen;
            if next.mlen == 0 {
                break;
            }
            store_start -= 1;
            opt[store_start] = next;
            stretch -= (next.litlen + next.mlen) as usize;
        }
        for o in &opt[store_start..=store_end] {
            let (llen, mlen, off) = (o.litlen, o.mlen, o.off);
            if mlen == 0 {
                ip = anchor + llen as usize;
                continue;
            }
            ms.stats
                .update(&d[anchor..anchor + llen as usize], off, mlen);
            out.push((llen, off, mlen));
            anchor += (llen + mlen) as usize;
            ip = anchor;
        }
        ms.stats.set_base_prices();
    }
}

/// `ZSTD_insertBt1` without a dictionary: adds `curr` to the binary tree `bt` that
/// `hash` heads. Returns how far to go on.
#[allow(clippy::too_many_arguments)]
fn insert_bt1(
    d: &[u8],
    w: &Window,
    p: &Params,
    hash: &mut [u32],
    bt: &mut [u32],
    curr: u32,
    iend: usize,
    target: u32,
) -> u32 {
    let pos = |idx: u32| (idx - w.off) as usize;
    let ip = pos(curr);
    let h = crate::window::hash(d, ip, p.hash_log, p.min_match.clamp(3, 6));
    let bt_mask = (1u32 << (p.chain_log - 1)) - 1;
    let mut match_index = hash[h];
    let (mut common_smaller, mut common_larger) = (0usize, 0usize);
    let bt_low = curr.saturating_sub(bt_mask);
    let mut smaller: Slot = Some(2 * (curr & bt_mask) as usize);
    let mut larger: Slot = Some(2 * (curr & bt_mask) as usize + 1);
    let max = 1u32 << p.window_log;
    let window_low = if target.wrapping_sub(w.low_limit) > max {
        target - max
    } else {
        w.low_limit
    };
    let mut match_end = curr + 8 + 1;
    let mut best = 8usize;
    let mut compares = 1u32 << p.search_log;
    let set = |bt: &mut [u32], s: Slot, v: u32| {
        if let Some(i) = s {
            bt[i] = v;
        }
    };
    hash[h] = curr;
    while compares > 0 && match_index >= window_low {
        let next = 2 * (match_index & bt_mask) as usize;
        let mut len = common_smaller.min(common_larger);
        let m = pos(match_index);
        len += count(d, ip + len, m + len, iend);
        if len > best {
            best = len;
            if len as u32 > match_end - match_index {
                match_end = match_index + len as u32;
            }
        }
        if ip + len == iend {
            break;
        }
        if d[m + len] < d[ip + len] {
            set(bt, smaller, match_index);
            common_smaller = len;
            if match_index <= bt_low {
                smaller = None;
                break;
            }
            smaller = Some(next + 1);
            match_index = bt[next + 1];
        } else {
            set(bt, larger, match_index);
            common_larger = len;
            if match_index <= bt_low {
                larger = None;
                break;
            }
            larger = Some(next);
            match_index = bt[next];
        }
        compares -= 1;
    }
    set(bt, smaller, 0);
    set(bt, larger, 0);
    let positions = if best > 384 {
        192.min((best - 384) as u32)
    } else {
        0
    };
    positions.max(match_end - (curr + 8))
}

/// `ZSTD_updateTree`: adds the positions up to `ip` to the binary tree, as the library
/// fills it for `btlazy2` and the optimal parsers.
pub(crate) fn update_tree(
    d: &[u8],
    w: &mut Window,
    p: &Params,
    hash: &mut [u32],
    bt: &mut [u32],
    ip: usize,
    iend: usize,
) {
    let target = ip as u32 + w.off;
    let mut idx = w.next_to_update;
    while idx < target {
        idx += insert_bt1(d, w, p, hash, bt, idx, iend, target);
    }
    w.next_to_update = target;
}

impl<'a> Ms<'a> {
    /// The binary tree match state of the library over `data`, a job's content.
    pub(crate) fn new(data: &'a [u8], p: Params) -> Self {
        Ms {
            data,
            w: Window {
                off: START,
                low_limit: START,
                dict_limit: START,
                next_to_update: START,
            },
            p,
            hash: vec![0; 1 << p.hash_log],
            bt: vec![0; 1 << p.chain_log],
            hash3: vec![0; 1 << HASHLOG3_MAX.min(p.window_log)],
            hash_log3: HASHLOG3_MAX.min(p.window_log),
            stats: Stats::new(p.opt_level()),
        }
    }
}

impl Finder for Ms<'_> {
    fn window(&mut self) -> &mut Window {
        &mut self.w
    }

    fn load(&mut self, prefix: usize) {
        self.update_tree(prefix - HASH_READ_SIZE as usize, prefix);
    }

    fn block(&mut self, start: usize, end: usize, rep: &mut [u32; 3], mode: DictMode) -> Vec<Seq> {
        let len = end - start;
        // ZSTD_initStats_ultra: the first block of a frame is parsed once to gather
        // statistics, then forgotten.
        if self.p.ultra2()
            && mode == DictMode::NoDict
            && self.stats.ll_sum == 0
            && start as u32 + self.w.off == self.w.dict_limit
            && len > PREDEF_THRESHOLD
        {
            let mut tmp = *rep;
            let mut scratch = Vec::new();
            parse_block(self, start, end, &mut tmp, DictMode::NoDict, &mut scratch);
            self.w.off += len as u32;
            self.w.dict_limit += len as u32;
            self.w.low_limit = self.w.dict_limit;
            self.w.next_to_update = self.w.dict_limit;
        }
        let mut seqs = Vec::new();
        parse_block(self, start, end, rep, mode, &mut seqs);
        seqs
    }
}
