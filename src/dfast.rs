//! Predict block sequences with libzstd's double fast parser (`zstd_double_fast.c`,
//! 1.5.4 and 1.5.7), with or without an external dictionary. Add the window offset
//! to a position in the job to get libzstd's index.

// Translated from zstd_double_fast.c of libzstd 1.5.4 and 1.6.0; see opt.rs for the
// library's license.

use crate::params::{Params, Release};
use crate::window::{
    DictMode, Finder, HASH_READ_SIZE, START, Seq, Window, count, hash, rd32, rd64,
};

/// `kSearchStrength`: positions searched before the step grows.
const SEARCH_STRENGTH: u32 = 8;

pub(crate) struct DFast<'a> {
    data: &'a [u8],
    w: Window,
    p: Params,
    /// Indexed by 8 bytes (`hashTable`).
    long: Vec<u32>,
    /// Indexed by the minimum match (`chainTable`).
    short: Vec<u32>,
    mls: u32,
}

impl<'a> DFast<'a> {
    pub(crate) fn new(data: &'a [u8], p: Params) -> Self {
        DFast {
            data,
            w: Window {
                off: START,
                low_limit: START,
                dict_limit: START,
                next_to_update: START,
            },
            p,
            long: vec![0; 1 << p.hash_log],
            short: vec![0; 1 << p.chain_log],
            mls: if (4..=7).contains(&p.min_match) {
                p.min_match
            } else {
                4
            },
        }
    }

    fn hl(&self, pos: usize) -> usize {
        hash(self.data, pos, self.p.hash_log, 8)
    }

    fn hs(&self, pos: usize) -> usize {
        hash(self.data, pos, self.p.chain_log, self.mls)
    }

    /// The position of index `idx`, if the job's content holds it.
    fn at(&self, idx: u32) -> Option<usize> {
        let pos = idx.checked_sub(self.w.off)? as usize;
        (pos < self.data.len()).then_some(pos)
    }

    fn rd32_at(&self, idx: u32) -> Option<u32> {
        self.at(idx).map(|p| rd32(self.data, p))
    }

    fn rd64_at(&self, idx: u32) -> Option<u64> {
        self.at(idx).map(|p| rd64(self.data, p))
    }

    /// `ZSTD_getLowestPrefixIndex` and `ZSTD_getLowestMatchIndex`: no dictionary is loaded.
    fn lowest(&self, curr: u32, valid: u32) -> u32 {
        let max = 1u32 << self.p.window_log;
        if curr.wrapping_sub(valid) > max {
            curr - max
        } else {
            valid
        }
    }

    /// `ZSTD_compressBlock_doubleFast_noDict_generic`.
    fn no_dict(&mut self, start: usize, end: usize, rep: &mut [u32; 3], out: &mut Vec<Seq>) {
        let d = self.data;
        let off = self.w.off;
        let prefix_lowest_index = self.lowest(end as u32 + off, self.w.dict_limit);
        let prefix_lowest = prefix_lowest_index.saturating_sub(off) as usize;
        let ilimit = end.saturating_sub(HASH_READ_SIZE as usize);
        let (mut o1, mut o2) = (rep[0], rep[1]);
        let (mut saved1, mut saved2) = (0u32, 0u32);
        let step_incr = 1usize << SEARCH_STRENGTH;
        let mut ip = start;
        let mut anchor = start;
        if ip as u32 + off == prefix_lowest_index {
            ip += 1;
        }
        {
            let current = ip as u32 + off;
            let max_rep = current - self.lowest(current, self.w.dict_limit);
            if o2 > max_rep {
                saved2 = o2;
                o2 = 0;
            }
            if o1 > max_rep {
                saved1 = o1;
                o1 = 0;
            }
        }
        let rd32_back = |p: usize, o: u32| p.checked_sub(o as usize).map(|q| rd32(d, q));
        // The candidates at the current position: 1.5.7 takes the prefix's first one too
        // (ZSTD_selectAddr).
        let v154 = self.p.release == Release::V1_5_4;
        let valid = |idx: u32| idx > prefix_lowest_index || (!v154 && idx == prefix_lowest_index);

        'outer: loop {
            let mut step = 1usize;
            let mut next_step = ip + step_incr;
            let mut ip1 = ip + step;
            if ip1 > ilimit {
                break 'outer;
            }
            let mut hl0 = self.hl(ip);
            let mut idxl0 = self.long[hl0];
            let mut curr;
            let mut hl1 = 0;
            let mut idxl1;
            let (mut mlen, offset);
            // The match found: `None` for a repeat of the last offset, already stored.
            'found: {
                loop {
                    let hs0 = self.hs(ip);
                    let idxs0 = self.short[hs0];
                    curr = ip as u32 + off;
                    self.long[hl0] = curr;
                    self.short[hs0] = curr;

                    if o1 > 0 && rd32_back(ip + 1, o1) == Some(rd32(d, ip + 1)) {
                        mlen = count(d, ip + 5, ip + 5 - o1 as usize, end) + 4;
                        ip += 1;
                        out.push(((ip - anchor) as u32, 1, mlen as u32));
                        offset = None;
                        break 'found;
                    }

                    hl1 = self.hl(ip1);

                    if valid(idxl0)
                        && let Some(m) = self.at(idxl0)
                        && rd64(d, m) == rd64(d, ip)
                    {
                        mlen = count(d, ip + 8, m + 8, end) + 8;
                        let mut m = m;
                        while ip > anchor && m > prefix_lowest && d[ip - 1] == d[m - 1] {
                            ip -= 1;
                            m -= 1;
                            mlen += 1;
                        }
                        offset = Some((ip - m) as u32);
                        break 'found;
                    }

                    idxl1 = self.long[hl1];

                    if valid(idxs0)
                        && let Some(m0) = self.at(idxs0)
                        && rd32(d, m0) == rd32(d, ip)
                    {
                        if self.p.release != Release::V1_5_4 {
                            // 1.5.7: the short match, unless the long one at the next
                            // position is longer.
                            mlen = count(d, ip + 4, m0 + 4, end) + 4;
                            let mut m = m0;
                            if idxl1 > prefix_lowest_index
                                && let Some(m1) = self.at(idxl1)
                                && rd64(d, m1) == rd64(d, ip1)
                            {
                                let l1 = count(d, ip1 + 8, m1 + 8, end) + 8;
                                if l1 > mlen {
                                    ip = ip1;
                                    mlen = l1;
                                    m = m1;
                                }
                            }
                            while ip > anchor && m > prefix_lowest && d[ip - 1] == d[m - 1] {
                                ip -= 1;
                                m -= 1;
                                mlen += 1;
                            }
                            offset = Some((ip - m) as u32);
                            break 'found;
                        }
                        // _search_next_long
                        if idxl1 > prefix_lowest_index
                            && let Some(m1) = self.at(idxl1)
                            && rd64(d, m1) == rd64(d, ip1)
                        {
                            ip = ip1;
                            mlen = count(d, ip + 8, m1 + 8, end) + 8;
                            let mut m = m1;
                            while ip > anchor && m > prefix_lowest && d[ip - 1] == d[m - 1] {
                                ip -= 1;
                                m -= 1;
                                mlen += 1;
                            }
                            offset = Some((ip - m) as u32);
                            break 'found;
                        }
                        mlen = count(d, ip + 4, m0 + 4, end) + 4;
                        let mut m = m0;
                        while ip > anchor && m > prefix_lowest && d[ip - 1] == d[m - 1] {
                            ip -= 1;
                            m -= 1;
                            mlen += 1;
                        }
                        offset = Some((ip - m) as u32);
                        break 'found;
                    }

                    if ip1 >= next_step {
                        step += 1;
                        next_step += step_incr;
                    }
                    ip = ip1;
                    ip1 += step;
                    hl0 = hl1;
                    idxl0 = idxl1;
                    if ip1 > ilimit {
                        break 'outer;
                    }
                }
            }
            if let Some(offset) = offset {
                // _match_found
                o2 = o1;
                o1 = offset;
                if step < 4 {
                    self.long[hl1] = ip1 as u32 + off;
                }
                out.push(((ip - anchor) as u32, offset + 3, mlen as u32));
            }
            // _match_stored
            ip += mlen;
            anchor = ip;
            if ip <= ilimit {
                let ins = curr + 2;
                let ins_pos = (ins - off) as usize;
                let (a, b) = (self.hl(ins_pos), self.hl(ip - 2));
                self.long[a] = ins;
                self.long[b] = (ip - 2) as u32 + off;
                let (a, b) = (self.hs(ins_pos), self.hs(ip - 1));
                self.short[a] = ins;
                self.short[b] = (ip - 1) as u32 + off;
                while ip <= ilimit && o2 > 0 && rd32_back(ip, o2) == Some(rd32(d, ip)) {
                    let r = count(d, ip + 4, ip + 4 - o2 as usize, end) + 4;
                    core::mem::swap(&mut o1, &mut o2);
                    let (a, b) = (self.hs(ip), self.hl(ip));
                    self.short[a] = ip as u32 + off;
                    self.long[b] = ip as u32 + off;
                    out.push((0, 1, r as u32));
                    ip += r;
                    anchor = ip;
                }
            }
        }
        // _cleanup
        if saved1 != 0 && o1 != 0 {
            saved2 = saved1;
        }
        rep[0] = if o1 != 0 { o1 } else { saved1 };
        rep[1] = if o2 != 0 { o2 } else { saved2 };
    }

    /// `ZSTD_compressBlock_doubleFast_extDict_generic`: the content before the prefix is
    /// its own segment, contiguous with the prefix in the content.
    fn ext_dict(&mut self, start: usize, end: usize, rep: &mut [u32; 3], out: &mut Vec<Seq>) {
        let d = self.data;
        let off = self.w.off;
        let dict_start_index = self.lowest(end as u32 + off, self.w.low_limit);
        let prefix_start_index = self.w.dict_limit.max(dict_start_index);
        if prefix_start_index == dict_start_index {
            return self.no_dict(start, end, rep, out);
        }
        let dict_start = (dict_start_index - off) as usize;
        let prefix_start = (prefix_start_index - off) as usize;
        let low = |idx: u32| {
            if idx < prefix_start_index {
                dict_start
            } else {
                prefix_start
            }
        };
        // Whether a repeated offset reaches no further than the dictionary, without
        // straddling its end.
        let rep_ok = |idx: u32, o: u32, curr: u32| {
            (prefix_start_index - 1).wrapping_sub(idx) >= 3 && o <= curr - dict_start_index
        };
        let ilimit = end.saturating_sub(8);
        let (mut o1, mut o2) = (rep[0], rep[1]);
        let mut ip = start;
        let mut anchor = start;
        while ip < ilimit {
            let h_small = self.hs(ip);
            let mi = self.short[h_small];
            let h_long = self.hl(ip);
            let mli = self.long[h_long];
            let curr = ip as u32 + off;
            let rep_index = (curr + 1).wrapping_sub(o1);
            self.short[h_small] = curr;
            self.long[h_long] = curr;
            let mlen;
            if rep_ok(rep_index, o1, curr + 1) && self.rd32_at(rep_index) == Some(rd32(d, ip + 1)) {
                let m = (rep_index - off) as usize;
                mlen = count(d, ip + 5, m + 4, end) + 4;
                ip += 1;
                out.push(((ip - anchor) as u32, 1, mlen as u32));
            } else if mli > dict_start_index && self.rd64_at(mli) == Some(rd64(d, ip)) {
                let mut m = (mli - off) as usize;
                let lo = low(mli);
                let mut n = count(d, ip + 8, m + 8, end) + 8;
                let offset = curr - mli;
                while ip > anchor && m > lo && d[ip - 1] == d[m - 1] {
                    ip -= 1;
                    m -= 1;
                    n += 1;
                }
                mlen = n;
                o2 = o1;
                o1 = offset;
                out.push(((ip - anchor) as u32, offset + 3, mlen as u32));
            } else if mi > dict_start_index && self.rd32_at(mi) == Some(rd32(d, ip)) {
                let h3 = self.hl(ip + 1);
                let mi3 = self.long[h3];
                self.long[h3] = curr + 1;
                let offset;
                let mut n;
                if mi3 > dict_start_index && self.rd64_at(mi3) == Some(rd64(d, ip + 1)) {
                    let mut m = (mi3 - off) as usize;
                    let lo = low(mi3);
                    n = count(d, ip + 9, m + 8, end) + 8;
                    ip += 1;
                    offset = curr + 1 - mi3;
                    while ip > anchor && m > lo && d[ip - 1] == d[m - 1] {
                        ip -= 1;
                        m -= 1;
                        n += 1;
                    }
                } else {
                    let mut m = (mi - off) as usize;
                    let lo = low(mi);
                    n = count(d, ip + 4, m + 4, end) + 4;
                    offset = curr - mi;
                    while ip > anchor && m > lo && d[ip - 1] == d[m - 1] {
                        ip -= 1;
                        m -= 1;
                        n += 1;
                    }
                }
                mlen = n;
                o2 = o1;
                o1 = offset;
                out.push(((ip - anchor) as u32, offset + 3, mlen as u32));
            } else {
                ip += ((ip - anchor) >> SEARCH_STRENGTH) + 1;
                continue;
            }
            ip += mlen;
            anchor = ip;
            if ip <= ilimit {
                let ins = curr + 2;
                let ins_pos = (ins - off) as usize;
                let (a, b) = (self.hl(ins_pos), self.hl(ip - 2));
                self.long[a] = ins;
                self.long[b] = (ip - 2) as u32 + off;
                let (a, b) = (self.hs(ins_pos), self.hs(ip - 1));
                self.short[a] = ins;
                self.short[b] = (ip - 1) as u32 + off;
                while ip <= ilimit {
                    let current2 = ip as u32 + off;
                    let rep_index2 = current2.wrapping_sub(o2);
                    if rep_ok(rep_index2, o2, current2)
                        && self.rd32_at(rep_index2) == Some(rd32(d, ip))
                    {
                        let m = (rep_index2 - off) as usize;
                        let r = count(d, ip + 4, m + 4, end) + 4;
                        core::mem::swap(&mut o1, &mut o2);
                        out.push((0, 1, r as u32));
                        let (a, b) = (self.hs(ip), self.hl(ip));
                        self.short[a] = current2;
                        self.long[b] = current2;
                        ip += r;
                        anchor = ip;
                        continue;
                    }
                    break;
                }
            }
        }
        rep[0] = o1;
        rep[1] = o2;
    }
}

impl Finder for DFast<'_> {
    fn window(&mut self) -> &mut Window {
        &mut self.w
    }

    /// `ZSTD_fillDoubleHashTableForCCtx`, loading every third position.
    fn load(&mut self, prefix: usize) {
        let iend = prefix - HASH_READ_SIZE as usize;
        let mut ip = (self.w.next_to_update - self.w.off) as usize;
        while ip + 2 <= iend {
            let curr = ip as u32 + self.w.off;
            let (s, l) = (self.hs(ip), self.hl(ip));
            self.short[s] = curr;
            self.long[l] = curr;
            ip += 3;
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
