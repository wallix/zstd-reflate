//! Rebuild a Zstandard frame from its decoded content and corrections.
//!
//! Pass one dictionary-free frame and its exact decoded bytes to [`reflate`]. Deduplicate
//! the content in a chunk store and save the corrections per frame. Pass both to
//! [`inflate`] to recover the original frame byte for byte.
//!
//! A [`Profile`] predicts blocks and matches. Each matching block costs one tag byte
//! before compression. Corrections encode runs of correct matches, missed matches
//! and differences in block headers and offset codes.
//!
//! [`profile`] identifies the predictor. Rebuilding needs a build that supports the
//! corrections' format version and produces identical predictions.
//!
//! The crate forbids `unsafe` code.

#![forbid(unsafe_code)]

use zstd_codec::dissect::{Block, Frame, Sequence};
use zstd_codec::{Decoder, Encoder, Level};

mod dfast;
mod entropy;
mod lazy;
#[cfg(test)]
mod libzstd;
mod opt;
mod par;
mod params;
mod presplit;
mod window;

pub use params::{Feed, Release};
use params::{Params, Strategy};

/// Version of the corrections format.
const VERSION: u8 = 1;

/// Largest content [`inflate`] decompresses corrections to, as a check on corrupt input.
const CORRECTIONS_MAX: usize = 1 << 30;

/// Frame, correction and predictor errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Malformed frame or corrections, or a mismatch with the content.
    Corrupt,
    /// The codec failed on the frame or corrections.
    Zstd(zstd_codec::Error),
    /// The predictor failed or was unavailable.
    Predictor(String),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Corrupt => f.write_str("malformed frame or corrections"),
            Error::Zstd(e) => write!(f, "zstd: {e}"),
            Error::Predictor(e) => write!(f, "predictor: {e}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<zstd_codec::Error> for Error {
    fn from(e: zstd_codec::Error) -> Self {
        Error::Zstd(e)
    }
}

/// The encoder settings a predictor uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// `zstd-codec`'s encoder, with no size pledge.
    Codec(Level),
    /// Rust model of libzstd, fed as `feed`. It covers every strategy except `fast`:
    /// levels 3–22, and level 2 for declared sizes in (128, 256] KiB.
    Native {
        level: i32,
        release: Release,
        feed: Feed,
    },
}

/// Codec levels by their number in corrections: new levels go last.
const CODEC_LEVELS: [Level; 6] = [
    Level::FastDecode,
    Level::Fast,
    Level::Better,
    Level::Best,
    Level::Strong,
    Level::Max,
];

impl Profile {
    fn write(self, w: &mut Vec<u8>) {
        match self {
            Profile::Codec(level) => {
                w.push(1);
                let i = CODEC_LEVELS.iter().position(|&l| l == level).unwrap_or(0);
                w.push(i as u8);
            }
            Profile::Native {
                level,
                release: Release::V1_5_7,
                feed: Feed::Stream,
            } => {
                w.push(2);
                put(w, zigzag(i64::from(level)));
            }
            Profile::Native {
                level,
                release,
                feed,
            } => {
                w.push(3);
                put(w, zigzag(i64::from(level)));
                w.push(match release {
                    Release::V1_5_4 => 0,
                    Release::V1_5_7 => 1,
                });
                w.push(match feed {
                    Feed::Stream => 0,
                    Feed::Workers => 1,
                    Feed::Whole => 2,
                });
            }
        }
    }

    fn read(r: &mut Reader) -> Result<Self, Error> {
        Ok(match r.byte()? {
            1 => Profile::Codec(
                *CODEC_LEVELS
                    .get(usize::from(r.byte()?))
                    .ok_or(Error::Corrupt)?,
            ),
            t @ (2 | 3) => {
                let level = i32::try_from(unzigzag(r.get()?)).map_err(|_| Error::Corrupt)?;
                if t == 2 {
                    Profile::Native {
                        level,
                        release: Release::V1_5_7,
                        feed: Feed::Stream,
                    }
                } else {
                    let release = match r.byte()? {
                        0 => Release::V1_5_4,
                        1 => Release::V1_5_7,
                        _ => return Err(Error::Corrupt),
                    };
                    let feed = match r.byte()? {
                        0 => Feed::Stream,
                        1 => Feed::Workers,
                        2 => Feed::Whole,
                        _ => return Err(Error::Corrupt),
                    };
                    Profile::Native {
                        level,
                        release,
                        feed,
                    }
                }
            }
            _ => return Err(Error::Corrupt),
        })
    }

    /// The frame the predictor writes for `content`.
    fn predict(self, content: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Profile::Codec(level) => {
                let mut out = Vec::new();
                Encoder::new(level).compress_unsized(content, &mut out);
                Ok(out)
            }
            Profile::Native { .. } => Err(Error::Predictor("predicts no frame".into())),
        }
    }

    /// The frame the predictor writes for `content`, dissected, with its parse; none for a
    /// predictor of matches only.
    fn reference(
        self,
        content: &[u8],
        pledged: Option<u64>,
    ) -> Result<Option<(Frame, Parse)>, Error> {
        if let Profile::Native {
            level,
            release,
            feed,
        } = self
        {
            let p = native_params(level, release, pledged)?;
            let jobs = parse_native(content, p, feed, pledged, &|| {
                entropy::Encoder::new(content, &p)
            });
            let f = Frame {
                header: Vec::new(),
                blocks: jobs.into_iter().flat_map(|j| j.blocks).collect(),
                checksum: false,
            };
            let parse = matches(&f)?;
            return Ok(Some((f, parse)));
        }
        let f = Frame::dissect_parallel(&self.predict(content)?, par::threads(64))?.0;
        let parse = matches(&f)?;
        Ok(Some((f, parse)))
    }
}

/// Whether a built-in match finder follows the library with `p`: all but `fast`.
fn native(p: &Params) -> bool {
    p.strategy != Strategy::Fast
}

/// Whether content of `len` bytes given whole, its size declared, makes another frame
/// than streamed: 1.5.7 cuts blocks in one chunk rather than in chunks of a block, and
/// neither release wraps its input buffer around.
fn whole_differs(p: &Params, size: Option<u64>, len: usize) -> bool {
    let block = window::BLOCK.min(1 << p.window_log);
    size.is_some()
        && match p.release {
            Release::V1_5_7 => len > block,
            Release::V1_5_4 => len > (1usize << p.window_log) + block,
        }
}

/// The content size the encoder was told, if the frame `header` declares one: `len`.
fn pledged(header: &[u8], len: usize) -> Option<u64> {
    let fhd = *header.get(4)?;
    (fhd >> 6 != 0 || fhd & 0x20 != 0).then_some(len as u64)
}

/// The parameters of a level whose match finder is built in.
fn native_params(level: i32, release: Release, pledged: Option<u64>) -> Result<Params, Error> {
    Params::level(level, release, pledged)
        .filter(native)
        .ok_or_else(|| Error::Predictor(format!("no parser for level {level}")))
}

/// Memory the threads parsing jobs at once may take.
const JOBS_MEMORY: u64 = 4 << 30;

/// Runs the built-in match finder of `p` over `content`, the blocks of each job given to a
/// sink `sink` makes: jobs run on threads when the library ran them on workers.
fn parse_native<S: window::Sink + Send>(
    content: &[u8],
    p: Params,
    feed: Feed,
    pledged: Option<u64>,
    sink: &(dyn Fn() -> S + Sync),
) -> Vec<S> {
    // Tables, and the job's content.
    let memory = (4u64 << p.hash_log) + (8u64 << p.chain_log) + p.job() as u64;
    let threads = par::threads(64).min((JOBS_MEMORY / memory).max(1) as usize);
    if p.strategy == Strategy::DFast {
        window::parse(
            content,
            p,
            feed,
            pledged,
            threads,
            &|c| dfast::DFast::new(c, p),
            sink,
        )
    } else if p.strategy < Strategy::BtOpt {
        window::parse(
            content,
            p,
            feed,
            pledged,
            threads,
            &|c| lazy::Lazy::new(c, p),
            sink,
        )
    } else {
        window::parse(
            content,
            p,
            feed,
            pledged,
            threads,
            &|c| opt::Ms::new(c, p),
            sink,
        )
    }
}

/// The matches of the predicted frame `reference` and their offset values, for a frame
/// whose blocks are `spans`, compressed or not as `kinds` says: only matches ending in a
/// compressed block count.
fn predicted(
    reference: Option<&(Frame, Parse)>,
    spans: &[Span],
    kinds: &[bool],
) -> Result<(Vec<Match>, Vec<u32>), Error> {
    let Some((_, (_, ms, values))) = reference else {
        return Err(Error::Corrupt);
    };
    // Matches follow each other, so their last bytes only move forward through `spans`.
    let mut i = 0;
    let mut out = (Vec::with_capacity(ms.len()), Vec::with_capacity(ms.len()));
    for (m, &v) in ms.iter().zip(values) {
        let last = m.pos + u64::from(m.len) - 1;
        while spans.get(i).is_some_and(|s| s.start + s.len <= last) {
            i += 1;
        }
        if spans.get(i).is_some_and(|s| s.start <= last) && kinds.get(i) == Some(&true) {
            out.0.push(*m);
            out.1.push(v);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- varints

fn put(w: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        w.push(v as u8 | 0x80);
        v >>= 7;
    }
    w.push(v as u8);
}

fn put_bytes(w: &mut Vec<u8>, b: &[u8]) {
    put(w, b.len() as u64);
    w.extend_from_slice(b);
}

fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn unzigzag(v: u64) -> i64 {
    (v >> 1) as i64 ^ -((v & 1) as i64)
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, Error> {
        let v = *self.b.get(self.pos).ok_or(Error::Corrupt)?;
        self.pos += 1;
        Ok(v)
    }

    fn get(&mut self) -> Result<u64, Error> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.byte()?;
            v |= u64::from(b & 0x7F) << shift;
            if b < 0x80 {
                return Ok(v);
            }
        }
        Err(Error::Corrupt)
    }

    fn usize(&mut self) -> Result<usize, Error> {
        usize::try_from(self.get()?).map_err(|_| Error::Corrupt)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        u32::try_from(self.get()?).map_err(|_| Error::Corrupt)
    }

    fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        let n = self.usize()?;
        let v = self
            .b
            .get(self.pos..self.pos.checked_add(n).ok_or(Error::Corrupt)?)
            .ok_or(Error::Corrupt)?;
        self.pos += n;
        Ok(v.to_vec())
    }
}

// ---------------------------------------------------------------- matches

/// A match at a content position, with its offset in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Match {
    pos: u64,
    len: u32,
    off: u32,
}

/// The offset an offset value names, as a decoder finds it, updating the repeated
/// offsets.
fn resolve(reps: &mut [u32; 3], value: u32, ll0: bool) -> u32 {
    if value > 3 {
        let off = value - 3;
        *reps = [off, reps[0], reps[1]];
        return off;
    }
    let k = (value - 1 + u32::from(ll0)) as usize;
    if k == 0 {
        return reps[0];
    }
    let off = if k == 3 {
        reps[0].wrapping_sub(1)
    } else {
        reps[k]
    };
    if k != 1 {
        reps[2] = reps[1];
    }
    reps[1] = reps[0];
    reps[0] = off;
    off
}

/// The offset value an encoder writes for `off`: a repeated offset when one names it.
fn canonical(reps: &[u32; 3], off: u32, ll0: bool) -> u32 {
    if !ll0 {
        if off == reps[0] {
            return 1;
        }
        if off == reps[1] {
            return 2;
        }
        if off == reps[2] {
            return 3;
        }
    } else {
        if off == reps[1] {
            return 1;
        }
        if off == reps[2] {
            return 2;
        }
        if off == reps[0].wrapping_sub(1) {
            return 3;
        }
    }
    off + 3
}

/// The offset value expected for `off`: the canonical one, unless the predictor wrote
/// the same match with its offset in full.
fn expected(reps: &[u32; 3], off: u32, ll0: bool, raw: bool) -> u32 {
    if raw {
        off + 3
    } else {
        canonical(reps, off, ll0)
    }
}

/// The largest window zstd-codec's encoder declares at `level`: less for a shorter
/// content.
fn codec_window(level: Level) -> u64 {
    match level {
        Level::Fast => 512 << 10,
        Level::Strong | Level::Max => 128 << 20,
        _ => 2 << 20,
    }
}

/// A block's content position and length.
#[derive(Debug, Clone, Copy)]
struct Span {
    start: u64,
    len: u64,
}

/// A frame's block spans, its matches, and their offset values.
type Parse = (Vec<Span>, Vec<Match>, Vec<u32>);

/// The spans of a frame's blocks, its matches, and its offset values.
fn matches(f: &Frame) -> Result<Parse, Error> {
    let mut spans = Vec::with_capacity(f.blocks.len());
    let mut ms = Vec::new();
    let mut values = Vec::new();
    let mut reps = [1u32, 4, 8];
    let mut pos = 0u64;
    for b in &f.blocks {
        let len = b.content_len()? as u64;
        spans.push(Span { start: pos, len });
        if let Block::Compressed { sequences, .. } = b {
            let mut p = pos;
            for s in sequences {
                p += u64::from(s.lit);
                let off = resolve(&mut reps, s.off, s.lit == 0);
                ms.push(Match {
                    pos: p,
                    len: s.len,
                    off,
                });
                values.push(s.off);
                p += u64::from(s.len);
            }
        }
        pos += len;
    }
    Ok((spans, ms, values))
}

/// The same block, sequences aside.
fn alike(a: &Block, b: &Block) -> bool {
    match (a, b) {
        (
            Block::Compressed {
                literals: la,
                tables: ta,
                ..
            },
            Block::Compressed {
                literals: lb,
                tables: tb,
                ..
            },
        ) => la == lb && ta == tb,
        _ => a == b,
    }
}

/// How many of `blocks`, whose spans are `spans`, the predicted ones bound and describe
/// alike.
fn alike_blocks(blocks: &[Block], spans: &[Span], pspans: &[Span], pblocks: &[Block]) -> usize {
    let mut pj = 0usize;
    let mut n = 0;
    for (b, s) in blocks.iter().zip(spans) {
        while pspans.get(pj).is_some_and(|p| p.start < s.start) {
            pj += 1;
        }
        if let (Some(p), Some(pb)) = (pspans.get(pj), pblocks.get(pj))
            && p.start == s.start
            && p.len == s.len
            && alike(b, pb)
        {
            n += 1;
        }
    }
    n
}

/// The last three distinct offsets of the matches so far, most recent first.
struct Recent([u32; 3]);

impl Recent {
    fn push(&mut self, off: u32) {
        if let Some(i) = self.0.iter().position(|&o| o == off) {
            self.0[..=i].rotate_right(1);
        } else {
            self.0 = [off, self.0[0], self.0[1]];
        }
    }
}

/// How many predicted matches on each side of the next one lend their offsets.
const NEAR: usize = 8;
/// Codes of offsets that are neither recent nor near.
const FAR: u64 = 3 + 2 * NEAR as u64;

/// The offset code of `off`: a recent offset, one of a predicted match near `j`, or the
/// offset itself.
fn off_code(recent: &Recent, pred: &[Match], j: usize, off: u32) -> u64 {
    if let Some(i) = recent.0.iter().position(|&o| o == off) {
        return i as u64;
    }
    match near(recent, pred, j).iter().position(|&o| o == off) {
        Some(i) => 3 + i as u64,
        None => FAR + u64::from(off),
    }
}

fn code_off(recent: &Recent, pred: &[Match], j: usize, code: u64) -> Result<u32, Error> {
    match code {
        0..3 => Ok(recent.0[code as usize]),
        _ if code < FAR => near(recent, pred, j)
            .get((code - 3) as usize)
            .copied()
            .ok_or(Error::Corrupt),
        _ => u32::try_from(code - FAR).map_err(|_| Error::Corrupt),
    }
}

/// The distinct offsets of the predicted matches around `j`, nearest first, recent ones
/// left out.
fn near(recent: &Recent, pred: &[Match], j: usize) -> Vec<u32> {
    let mut v = Vec::with_capacity(2 * NEAR);
    let mut add = |i: usize| {
        if let Some(m) = pred.get(i)
            && !recent.0.contains(&m.off)
            && !v.contains(&m.off)
        {
            v.push(m.off);
        }
    };
    for d in 0..NEAR {
        add(j + d);
        if let Some(i) = j.checked_sub(d + 1) {
            add(i);
        }
    }
    v
}

/// The first predicted match at or after `cursor`, from `j` on.
fn next_at(pred: &[Match], j: &mut usize, cursor: u64) -> Option<Match> {
    while pred.get(*j).is_some_and(|m| m.pos < cursor) {
        *j += 1;
    }
    pred.get(*j).copied()
}

/// How many matches of `actual` the predicted `pred` has, as corrections count them.
fn hits(actual: &[Match], pred: &[Match]) -> usize {
    let (mut j, mut cursor, mut n) = (0usize, 0u64, 0usize);
    for a in actual {
        if next_at(pred, &mut j, cursor) == Some(*a) {
            n += 1;
        }
        cursor = a.pos + u64::from(a.len);
    }
    n
}

// ---------------------------------------------------------------- corrections

/// Whether each block is compressed.
fn kinds(f: &Frame) -> Vec<bool> {
    f.blocks
        .iter()
        .map(|b| matches!(b, Block::Compressed { .. }))
        .collect()
}

/// The spans and blocks of the predicted frame, none for a predictor of matches only.
fn reference_blocks(reference: Option<&(Frame, Parse)>) -> (&[Span], &[Block]) {
    match reference {
        Some((f, (spans, _, _))) => (spans, &f.blocks),
        None => (&[], &[]),
    }
}

/// Generate corrections with `profile`. `reflate_with` checks the content length
/// but skips the round trip. Verify it with [`inflate`].
pub fn reflate_with(frame: &[u8], content: &[u8], profile: Profile) -> Result<Vec<u8>, Error> {
    Ok(reflate_reference(frame, content, profile)?.corrections)
}

/// Corrections, with the frame their predictor writes, dissected, with its parse.
struct Made {
    corrections: Vec<u8>,
    reference: Option<(Frame, Parse)>,
    /// Whether the predictor made every block and match of the frame.
    exact: bool,
}

/// [`reflate_with`], and what else it knows.
fn reflate_reference(frame: &[u8], content: &[u8], profile: Profile) -> Result<Made, Error> {
    reflate_dissected(&Dissected::of(frame, content)?, content, profile)
}

/// A frame dissected, checked against its content, with its parse and block kinds.
struct Dissected {
    actual: Frame,
    parse: Parse,
    kinds: Vec<bool>,
    window: u64,
}

impl Dissected {
    fn of(frame: &[u8], content: &[u8]) -> Result<Self, Error> {
        let (actual, len) = Frame::dissect_parallel(frame, par::threads(64))?;
        if len != frame.len() || actual.content_len()? != content.len() {
            return Err(Error::Corrupt);
        }
        let parse = matches(&actual)?;
        let kinds = kinds(&actual);
        let window = zstd_codec::frame_info(frame)?.window_size;
        Ok(Dissected {
            actual,
            parse,
            kinds,
            window,
        })
    }
}

/// [`reflate_reference`] of a frame dissected.
fn reflate_dissected(d: &Dissected, content: &[u8], profile: Profile) -> Result<Made, Error> {
    let mut exact = true;
    let actual = &d.actual;
    let reference = profile.reference(content, pledged(&actual.header, content.len()))?;
    let (spans, ms, values) = (&d.parse.0, &d.parse.1, &d.parse.2);
    let kinds = &d.kinds;
    let (pms, pvalues) = predicted(reference.as_ref(), spans, kinds)?;
    let (pspans, pblocks) = reference_blocks(reference.as_ref());

    let mut w = Vec::new();
    w.push(VERSION);
    profile.write(&mut w);
    put_bytes(&mut w, &actual.header);
    w.push(u8::from(actual.checksum));
    put(&mut w, actual.blocks.len() as u64);
    let mut pj = 0usize;
    for (b, s) in actual.blocks.iter().zip(spans) {
        while pspans.get(pj).is_some_and(|p| p.start < s.start) {
            pj += 1;
        }
        if let (Some(p), Some(pb)) = (pspans.get(pj), pblocks.get(pj))
            && p.start == s.start
            && p.len == s.len
            && alike(b, pb)
        {
            w.push(0);
            continue;
        }
        exact = false;
        match b {
            Block::Raw(n) => {
                w.push(1);
                put(&mut w, u64::from(*n));
            }
            Block::Rle(byte, n) => {
                w.push(2);
                w.push(*byte);
                put(&mut w, u64::from(*n));
            }
            Block::Compressed {
                literals, tables, ..
            } => {
                w.push(3);
                put(&mut w, s.len);
                put_bytes(&mut w, literals);
                put_bytes(&mut w, tables);
            }
        }
    }

    put(&mut w, ms.len() as u64);
    let (mut j, mut cursor) = (0usize, 0u64);
    let mut recent = Recent([1, 4, 8]);
    let mut raw = vec![false; ms.len()];
    let mut i = 0usize;
    while i < ms.len() {
        let mut run = 0u64;
        while let Some(a) = ms.get(i)
            && next_at(&pms, &mut j, cursor) == Some(*a)
        {
            raw[i] = pvalues.get(j).is_some_and(|&v| v > 3);
            run += 1;
            recent.push(a.off);
            cursor = a.pos + u64::from(a.len);
            i += 1;
        }
        put(&mut w, run);
        if i == ms.len() {
            break;
        }
        let from = i;
        let mut misses = Vec::new();
        while let Some(a) = ms.get(i)
            && next_at(&pms, &mut j, cursor) != Some(*a)
        {
            put(&mut misses, a.pos - cursor);
            put(&mut misses, u64::from(a.len - 3));
            put(&mut misses, off_code(&recent, &pms, j, a.off));
            recent.push(a.off);
            cursor = a.pos + u64::from(a.len);
            i += 1;
        }
        exact = false;
        put(&mut w, (i - from) as u64);
        w.extend_from_slice(&misses);
    }

    // Offset values that are not the canonical ones.
    let mut odd = Vec::new();
    let mut reps = [1u32, 4, 8];
    let mut k = 0usize;
    for b in &actual.blocks {
        if let Block::Compressed { sequences, .. } = b {
            for q in sequences {
                let off = ms[k].off;
                if expected(&reps, off, q.lit == 0, raw[k]) != values[k] {
                    odd.push((k, values[k]));
                }
                resolve(&mut reps, values[k], q.lit == 0);
                k += 1;
            }
        }
    }
    exact &= odd.is_empty();
    put(&mut w, odd.len() as u64);
    let mut last = 0usize;
    for (k, v) in odd {
        put(&mut w, (k - last) as u64);
        put(&mut w, u64::from(v));
        last = k;
    }

    let mut out = Vec::new();
    Encoder::new(Level::Best).compress(&w, &mut out);
    Ok(Made {
        corrections: out,
        reference,
        exact,
    })
}

/// Return `(score, profile)` pairs, highest first. Each correct match or block earns
/// one point over a prefix of up to 2 MiB. The shortlist can be empty.
pub fn candidates(frame: &[u8], content: &[u8]) -> Result<Vec<(usize, Profile)>, Error> {
    ranked(&Dissected::of(frame, content)?, content)
}

/// [`candidates`] of a frame dissected.
fn ranked(d: &Dissected, content: &[u8]) -> Result<Vec<(usize, Profile)>, Error> {
    let (actual, spans, ms, kinds, window) =
        (&d.actual, &d.parse.0, &d.parse.1, &d.kinds, d.window);
    // zstd-codec's levels first, then the built-in releases of the reference library:
    // on a tie, the earlier one.
    let mut all: Vec<Profile> = CODEC_LEVELS
        .into_iter()
        .filter(|&l| {
            // Without a declared size, the codec declares its window.
            if pledged(&actual.header, content.len()).is_none() {
                window == codec_window(l)
            } else {
                window <= codec_window(l)
            }
        })
        .map(Profile::Codec)
        .collect();
    let size = pledged(&actual.header, content.len());
    for release in [Release::V1_5_7, Release::V1_5_4] {
        // With a worker first: the command line tool's default, and dpkg's.
        for feed in [Feed::Workers, Feed::Stream, Feed::Whole] {
            all.extend(
                (1..=22)
                    .filter(|&l| {
                        // A frame of a single segment declares its size as its window.
                        Params::level(l, release, size).is_some_and(|p| {
                            native(&p)
                                && (1u64 << p.window_log == window
                                    || (size == Some(window) && window <= 1u64 << p.window_log))
                                && (feed != Feed::Whole || whole_differs(&p, size, content.len()))
                        })
                    })
                    .map(|level| Profile::Native {
                        level,
                        release,
                        feed,
                    }),
            );
        }
    }
    // Levels the declared size gives the same parameters make the same frame: the lowest.
    let mut seen: Vec<(Params, Feed)> = Vec::new();
    all.retain(|p| {
        let Profile::Native {
            level,
            release,
            feed,
        } = *p
        else {
            return true;
        };
        let Some(q) = Params::level(level, release, size) else {
            return true;
        };
        let new = !seen.contains(&(q, feed));
        seen.push((q, feed));
        new
    });
    // Signatures of the frame's matches that rule predictors out without running them;
    // all are kept if none is left.
    let signs = Signs::of(ms, spans, kinds, content);
    let kept: Vec<Profile> = all
        .iter()
        .copied()
        .filter(|p| signs.allow(p, size))
        .collect();
    if !kept.is_empty() {
        all = kept;
    }
    // A fast pass on the first blocks drops the predictors that already miss there; the
    // others are judged on the first 2 MiB.
    let first = rank(actual, ms, spans, kinds, content, size, 256 << 10, &all)?;
    let survivors: Vec<Profile> = match first.perfect {
        Some(_) if first.scored.iter().any(|&(n, _)| Some(n) == first.perfect) => first
            .scored
            .iter()
            .filter(|&&(n, _)| Some(n) == first.perfect)
            .map(|&(_, p)| p)
            .collect(),
        Some(_) => {
            let mut s = first.scored.clone();
            s.sort_by_key(|&(n, _)| core::cmp::Reverse(n));
            let keep: Vec<Profile> = s.iter().take(6).map(|&(_, p)| p).collect();
            all.iter().copied().filter(|p| keep.contains(p)).collect()
        }
        None => all.clone(),
    };
    // Perfect on the first blocks: the corrections of the tied ones decide, unless they
    // may part later, as a worker of 1.5.7 and a single thread do once a block is cut.
    let perfect = first
        .perfect
        .is_some_and(|f| first.scored.iter().any(|&(n, _)| n == f));
    let mut distinct: Vec<Profile> = Vec::new();
    for p in survivors.iter().map(|&p| match p {
        Profile::Native {
            level,
            release: Release::V1_5_4,
            ..
        } => Profile::Native {
            level,
            release: Release::V1_5_4,
            feed: Feed::Workers,
        },
        p => p,
    }) {
        if !distinct.contains(&p) {
            distinct.push(p);
        }
    }
    if (perfect && distinct.len() == 1) || content.len() <= 256 << 10 {
        let mut scored: Vec<(usize, Profile)> = first
            .scored
            .into_iter()
            .filter(|(_, p)| survivors.contains(p))
            .collect();
        scored.sort_by_key(|&(n, _)| core::cmp::Reverse(n));
        return Ok(scored);
    }
    // Ties part within a few blocks.
    let len = if perfect { 512 << 10 } else { 2 << 20 };
    let mut scored = rank(actual, ms, spans, kinds, content, size, len, &survivors)?.scored;
    // Stable: on a tie, the earlier candidate.
    scored.sort_by_key(|&(n, _)| core::cmp::Reverse(n));
    Ok(scored)
}

/// What a frame's matches show of the encoder that chose them.
struct Signs {
    /// A match of 3 bytes.
    len3: bool,
    /// A match that could have gone on, within its block.
    short: bool,
}

impl Signs {
    fn of(ms: &[Match], spans: &[Span], kinds: &[bool], content: &[u8]) -> Self {
        let len3 = ms.iter().any(|m| m.len == 3);
        let short = ms.iter().any(|m| {
            let end = m.pos + u64::from(m.len);
            let i = spans.partition_point(|s| s.start < end);
            let in_block = i > 0 && kinds[i - 1] && end < spans[i - 1].start + spans[i - 1].len;
            in_block
                && u64::from(m.off) <= end
                && content.get(end as usize) == content.get((end - u64::from(m.off)) as usize)
        });
        Signs { len3, short }
    }

    /// Whether `p` may have chosen those matches. The double fast, greedy and lazy
    /// parsers extend every match as far as it goes and find none below 4 bytes; the
    /// optimal parser none below its minimum.
    fn allow(&self, p: &Profile, size: Option<u64>) -> bool {
        let Profile::Native { level, release, .. } = *p else {
            return true;
        };
        let Some(q) = Params::level(level, release, size) else {
            return true;
        };
        match q.strategy {
            Strategy::DFast
            | Strategy::Greedy
            | Strategy::Lazy
            | Strategy::Lazy2
            | Strategy::BtLazy2 => !self.len3 && !self.short,
            _ => !(self.len3 && q.min_match > 3),
        }
    }
}

/// Scores of predictors on a prefix of a frame's content.
struct Ranked {
    /// Matches and blocks each predicts, in the order of the predictors given.
    scored: Vec<(usize, Profile)>,
    /// The score of a predictor that makes every match and block, if any is judged.
    perfect: Option<usize>,
}

/// The matches and blocks of the first `len` bytes of `content` each of `profiles`
/// predicts, run on those bytes alone.
#[allow(clippy::too_many_arguments)]
fn rank(
    actual: &Frame,
    ms: &[Match],
    spans: &[Span],
    kinds: &[bool],
    content: &[u8],
    size: Option<u64>,
    len: usize,
    profiles: &[Profile],
) -> Result<Ranked, Error> {
    let prefix = content
        .get(..content.len().min(len))
        .ok_or(Error::Corrupt)?;
    // What a predictor run on the prefix alone can make the same: not the last block,
    // nor the matches it may cut, unless the prefix is the whole content.
    let margin = if prefix.len() == content.len() {
        0
    } else {
        128 << 10
    };
    let within: Vec<Match> = ms
        .iter()
        .copied()
        .take_while(|m| m.pos + u64::from(m.len) + margin <= prefix.len() as u64)
        .collect();
    let blocks = spans
        .iter()
        .take_while(|s| s.start + s.len + margin <= prefix.len() as u64)
        .count();
    // A worker of 1.5.4 parses as a single thread does until its first job ends or the
    // input buffer wraps around: within the prefix, both predict the same. Those of 1.5.7
    // cut blocks in chunks of four.
    let same = |p: &Profile| -> Option<Profile> {
        let Profile::Native {
            level,
            release: release @ Release::V1_5_4,
            feed: Feed::Stream | Feed::Whole,
        } = *p
        else {
            return None;
        };
        let q = Params::level(level, release, size)?;
        let block = (128usize << 10).min(1 << q.window_log);
        (prefix.len() <= q.job().min((1usize << q.window_log) + block)).then_some(Profile::Native {
            level,
            release,
            feed: Feed::Workers,
        })
    };
    let run: Vec<Profile> = profiles
        .iter()
        .copied()
        .filter(|p| same(p).is_none_or(|q| !profiles.contains(&q)))
        .collect();
    let score = |&p: &Profile| -> Result<Option<usize>, Error> {
        let Ok(reference) = p.reference(prefix, size) else {
            return Ok(None);
        };
        let (pms, _) = predicted(reference.as_ref(), spans, kinds)?;
        let (pspans, pblocks) = reference_blocks(reference.as_ref());
        let alike = alike_blocks(&actual.blocks[..blocks], &spans[..blocks], pspans, pblocks);
        Ok(Some(hits(&within, &pms) + alike))
    };
    let scores = par::map(&run, par::threads(16), &score);
    let mut by: Vec<(Profile, usize)> = Vec::new();
    for (p, n) in run.iter().zip(scores) {
        if let Some(n) = n? {
            by.push((*p, n));
        }
    }
    let mut scored = Vec::new();
    for &p in profiles {
        let key = same(&p).filter(|q| run.contains(q)).unwrap_or(p);
        if let Some(&(_, n)) = by.iter().find(|(q, _)| *q == key) {
            scored.push((n, p));
        }
    }
    let full = within.len() + blocks;
    Ok(Ranked {
        scored,
        perfect: (full > 0).then_some(full),
    })
}

/// Generate corrections for one frame and its exact decoded bytes.
///
/// `reflate` tries up to six profiles tied for first in [`candidates`]. If the first
/// misses, it keeps the shortest corrections among those tried. It fails if no profile
/// qualifies or the rebuilt bytes differ from `frame`.
pub fn reflate(frame: &[u8], content: &[u8]) -> Result<Vec<u8>, Error> {
    let d = Dissected::of(frame, content)?;
    let ranked = ranked(&d, content)?;
    let top = ranked
        .first()
        .ok_or_else(|| Error::Predictor("no predictor".into()))?
        .0;
    // Up to six, each fed or released otherwise first: levels next to each other, and
    // releases and feeds that part only past a window, often tie on the prefix the
    // ranking runs.
    let all: Vec<Profile> = ranked
        .iter()
        .take_while(|(n, _)| *n == top)
        .map(|&(_, p)| p)
        .collect();
    let kind = |p: &Profile| match *p {
        Profile::Native { release, feed, .. } => Some((release, feed)),
        Profile::Codec(_) => None,
    };
    let mut tied: Vec<Profile> = Vec::new();
    for p in &all {
        if tied.len() < 6 && !tied.iter().any(|t| kind(t) == kind(p)) {
            tied.push(*p);
        }
    }
    for p in &all {
        if tied.len() < 6 && !tied.contains(p) {
            tied.push(*p);
        }
    }
    // The first, alone: when it makes the whole frame, the others cannot do better.
    let mut best = reflate_dissected(&d, content, *tied.first().ok_or(Error::Corrupt)?)?;
    if !best.exact {
        let rest = &tied[1..];
        for m in par::map(rest, rest.len(), &|&p| reflate_dissected(&d, content, p)) {
            let m = m?;
            if m.corrections.len() < best.corrections.len() {
                best = m;
            }
        }
    }
    let Made {
        corrections: c,
        reference,
        ..
    } = best;
    let mut back = Vec::with_capacity(frame.len());
    inflate_with(&c, content, reference.as_ref(), &mut back)?;
    if back != frame {
        return Err(Error::Corrupt);
    }
    Ok(c)
}

/// Read the predictor even if this build can't run it. `profile` checks the format
/// version and skips the correction records.
pub fn profile(corrections: &[u8]) -> Result<Profile, Error> {
    let w = Decoder::new().decode_to_vec(corrections, CORRECTIONS_MAX)?;
    let mut r = Reader { b: &w, pos: 0 };
    if r.byte()? != VERSION {
        return Err(Error::Corrupt);
    }
    Profile::read(&mut r)
}

/// Rebuild the frame from the original `content` and append it to `out`.
///
/// `inflate` accepts up to 1 GiB of decoded corrections. If the content or predictor
/// output changes, `inflate` can return `Ok` with wrong bytes. Errors can leave
/// partial output.
pub fn inflate(corrections: &[u8], content: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    inflate_with(corrections, content, None, out)
}

/// [`inflate`], with the frame the predictor of the corrections writes, if known.
fn inflate_with(
    corrections: &[u8],
    content: &[u8],
    known: Option<&(Frame, Parse)>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let w = Decoder::new().decode_to_vec(corrections, CORRECTIONS_MAX)?;
    let mut r = Reader { b: &w, pos: 0 };
    if r.byte()? != VERSION {
        return Err(Error::Corrupt);
    }
    let profile = Profile::read(&mut r)?;
    let header = r.bytes()?;
    let checksum = r.byte()? != 0;
    let computed;
    let reference = match known {
        Some(r) => Some(r),
        None => {
            computed = profile.reference(content, pledged(&header, content.len()))?;
            computed.as_ref()
        }
    };
    let (pspans, pblocks) = reference_blocks(reference);

    // Blocks, with their spans; sequences come after.
    let n = r.usize()?;
    let mut blocks = Vec::with_capacity(n.min(1 << 20));
    let mut spans = Vec::with_capacity(n.min(1 << 20));
    let mut pos = 0u64;
    let mut pj = 0usize;
    for _ in 0..n {
        while pspans.get(pj).is_some_and(|p| p.start < pos) {
            pj += 1;
        }
        let (b, len) = match r.byte()? {
            0 => {
                let (p, b) = pspans
                    .get(pj)
                    .zip(pblocks.get(pj))
                    .filter(|(p, _)| p.start == pos)
                    .ok_or(Error::Corrupt)?;
                let b = match b {
                    Block::Compressed {
                        literals, tables, ..
                    } => Block::Compressed {
                        literals: literals.clone(),
                        tables: tables.clone(),
                        sequences: Vec::new(),
                    },
                    other => other.clone(),
                };
                (b, p.len)
            }
            1 => {
                let n = r.u32()?;
                (Block::Raw(n), u64::from(n))
            }
            2 => {
                let byte = r.byte()?;
                let n = r.u32()?;
                (Block::Rle(byte, n), u64::from(n))
            }
            3 => {
                let len = r.get()?;
                let literals = r.bytes()?;
                let tables = r.bytes()?;
                (
                    Block::Compressed {
                        literals,
                        tables,
                        sequences: Vec::new(),
                    },
                    len,
                )
            }
            _ => return Err(Error::Corrupt),
        };
        spans.push(Span { start: pos, len });
        blocks.push(b);
        pos = pos.checked_add(len).ok_or(Error::Corrupt)?;
    }

    // Matches.
    let kinds: Vec<bool> = blocks
        .iter()
        .map(|b| matches!(b, Block::Compressed { .. }))
        .collect();
    let (pms, pvalues) = predicted(reference, &spans, &kinds)?;
    let total = r.usize()?;
    let mut ms = Vec::with_capacity(total.min(1 << 24));
    let (mut j, mut cursor) = (0usize, 0u64);
    let mut recent = Recent([1, 4, 8]);
    let mut raw = Vec::with_capacity(total.min(1 << 24));
    while ms.len() < total {
        let run = r.usize()?;
        for _ in 0..run {
            let a = next_at(&pms, &mut j, cursor).ok_or(Error::Corrupt)?;
            raw.push(pvalues.get(j).is_some_and(|&v| v > 3));
            recent.push(a.off);
            cursor = a.pos + u64::from(a.len);
            ms.push(a);
        }
        if ms.len() >= total {
            break;
        }
        let misses = r.usize()?;
        for _ in 0..misses {
            let p = cursor.checked_add(r.get()?).ok_or(Error::Corrupt)?;
            let len = r.u32()?.checked_add(3).ok_or(Error::Corrupt)?;
            next_at(&pms, &mut j, cursor);
            let off = code_off(&recent, &pms, j, r.get()?)?;
            recent.push(off);
            cursor = p + u64::from(len);
            raw.push(false);
            ms.push(Match { pos: p, len, off });
        }
    }
    if ms.len() != total {
        return Err(Error::Corrupt);
    }

    let n_odd = r.usize()?;
    let mut odd = std::collections::HashMap::new();
    let mut k = 0usize;
    for _ in 0..n_odd {
        k += r.usize()?;
        odd.insert(k, r.u32()?);
    }
    if r.pos != w.len() {
        return Err(Error::Corrupt);
    }

    // Sequences of each block.
    let mut reps = [1u32, 4, 8];
    let mut it = ms.iter().enumerate().peekable();
    let mut end = 0u64;
    for (b, s) in blocks.iter_mut().zip(&spans) {
        let Block::Compressed { sequences, .. } = b else {
            continue;
        };
        let stop = s.start + s.len;
        while let Some(&(k, m)) = it.peek() {
            if m.pos >= stop {
                break;
            }
            let from = end.max(s.start);
            if m.pos < from || m.pos + u64::from(m.len) > stop {
                return Err(Error::Corrupt);
            }
            let lit = u32::try_from(m.pos - from).map_err(|_| Error::Corrupt)?;
            let ll0 = lit == 0;
            let value = match odd.get(&k) {
                Some(&v) => v,
                None => expected(&reps, m.off, ll0, raw.get(k).copied().unwrap_or(false)),
            };
            resolve(&mut reps, value, ll0);
            sequences.push(Sequence {
                lit,
                off: value,
                len: m.len,
            });
            end = m.pos + u64::from(m.len);
            it.next();
        }
    }
    if it.next().is_some() {
        return Err(Error::Corrupt);
    }
    Frame {
        header,
        blocks,
        checksum,
    }
    .rebuild_parallel(content, out, par::threads(64))?;
    Ok(())
}

#[cfg(test)]
mod tests;

/// Report how well `profile` predicts matches and blocks in `frame`.
#[doc(hidden)]
pub fn explain(frame: &[u8], content: &[u8], profile: Profile) -> Result<String, Error> {
    let (actual, _) = Frame::dissect(frame)?;
    let reference = profile.reference(content, pledged(&actual.header, content.len()))?;
    let (spans, ms, _) = matches(&actual)?;
    let (pms, _) = predicted(reference.as_ref(), &spans, &kinds(&actual))?;
    let (pspans, pblocks) = reference_blocks(reference.as_ref());
    let (mut j, mut cursor) = (0usize, 0u64);
    let (mut hit, mut same_pos, mut same_pos_len, mut same_pos_off, mut other) = (0, 0, 0, 0, 0);
    let mut runs = 0;
    let mut in_miss = false;
    for a in &ms {
        let p = next_at(&pms, &mut j, cursor);
        match p {
            Some(p) if p == *a => {
                hit += 1;
                in_miss = false;
            }
            Some(p) => {
                if !in_miss {
                    runs += 1;
                }
                in_miss = true;
                if p.pos == a.pos {
                    same_pos += 1;
                    if p.off == a.off {
                        same_pos_off += 1;
                    }
                    if p.len == a.len {
                        same_pos_len += 1;
                    }
                } else {
                    other += 1;
                }
            }
            None => other += 1,
        }
        cursor = a.pos + u64::from(a.len);
    }
    // Misses: their offset among the recent ones, or among those of predicted matches
    // near them; their position against the predicted match there.
    let (mut j, mut cursor) = (0usize, 0u64);
    let mut recent = Recent([1, 4, 8]);
    let (mut in_recent, mut in_near, mut miss) = (0, 0, 0);
    let mut delta0 = 0;
    for a in &ms {
        let p = next_at(&pms, &mut j, cursor);
        if p != Some(*a) {
            miss += 1;
            if recent.0.contains(&a.off) {
                in_recent += 1;
            } else if pms[j.saturating_sub(8)..(j + 8).min(pms.len())]
                .iter()
                .any(|m| m.off == a.off)
            {
                in_near += 1;
            }
            if a.pos == cursor {
                delta0 += 1;
            }
        }
        recent.push(a.off);
        cursor = a.pos + u64::from(a.len);
    }
    let detail = format!(
        "misses {miss}: offset recent {in_recent}, near a predicted one {in_near}; right after the previous match {delta0}"
    );
    let alike_blocks = alike_blocks(&actual.blocks, &spans, pspans, pblocks);
    let bounds = spans
        .iter()
        .filter(|s| pspans.iter().any(|p| p.start == s.start && p.len == s.len))
        .count();
    Ok(format!(
        "matches {} (predicted {}): hit {hit}, miss runs {runs}, at a predicted position {same_pos} \
         (same offset {same_pos_off}, same length {same_pos_len}), elsewhere {other}; \
         blocks {} (predicted {}): same bounds {bounds}, alike {alike_blocks}; {detail}",
        ms.len(),
        pms.len(),
        actual.blocks.len(),
        pblocks.len()
    ))
}

/// Return predicted matches, then actual matches, as `(position, length, offset)`.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub fn compare(
    frame: &[u8],
    content: &[u8],
    profile: Profile,
) -> Result<(Vec<(u64, u32, u32)>, Vec<(u64, u32, u32)>), Error> {
    let (f, _) = Frame::dissect(frame)?;
    let (spans, ms, _) = matches(&f)?;
    let reference = profile.reference(content, pledged(&f.header, content.len()))?;
    let (pms, _) = predicted(reference.as_ref(), &spans, &kinds(&f))?;
    let t = |v: &[Match]| v.iter().map(|m| (m.pos, m.len, m.off)).collect();
    Ok((t(&pms), t(&ms)))
}

/// Encode with `Codec` or return an error for `Native`.
#[doc(hidden)]
pub fn predict(profile: Profile, content: &[u8]) -> Result<Vec<u8>, Error> {
    profile.predict(content)
}
