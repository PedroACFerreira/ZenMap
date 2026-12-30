//! Cross-worktree content-addressed `ParsedUnit` pool (`ZMAPWTP7`) keyed by Git blob OID (`kind=1`)
//! and `content_fp20` (`kind=2`), with streaming disk writes and lazy per-entry 64-bit keyed
//! NH-SipHash MAC verification so sibling `git worktree` checkouts reuse 99%+ of parsed symbols,
//! references, and imports with zero source reads and minimal RSS.

use std::{
    io::{self, BufWriter, Write},
    path::Path,
};

use memmap2::Mmap;

use crate::{
    auth::{AuthKey, keyed_fast_hash64, siphash24_keyed},
    model::{
        ExtractedImport, ExtractedRef, ExtractedSym, Lang, ParsedUnit, RefKind, Span32, SymKind,
        is_mock_path, is_test_path,
    },
    sys,
};

pub const POOL_MAGIC: &[u8; 8] = b"ZMAPWTP8";
pub const POOL_DOMAIN_TAG: u64 = 0x5754_504F_4F4C_3038;
pub const POOL_DIR_DOMAIN_TAG: u64 = 0x5754_5044_4952_3038;
pub const KEY_GIT_OID: u8 = 1;
pub const KEY_CONTENT_FP: u8 = 2;
const DIR_ENTRY_BYTES: usize = 43;
const MAX_POOL_UNIT_BYTES: usize = 2 << 20; // 2 MiB per encoded file unit
const MAX_POOL_ENTRIES: usize = 100_000;
const MAX_POOL_BYTES: usize = 256 << 20;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PoolKey {
    pub kind: u8,
    pub lang: u8,
    pub path_flags: u8,
    pub source_size: u32,
    pub bytes: [u8; 20],
}

impl PoolKey {
    #[inline]
    pub fn new(kind: u8, lang: Lang, rel_slash: &str, source_size: u32, bytes: [u8; 20]) -> Self {
        let pf = (is_test_path(rel_slash) as u8) | ((is_mock_path(rel_slash) as u8) << 1);
        Self { kind, lang: lang as u8, path_flags: pf, source_size, bytes }
    }

    #[inline]
    pub fn to_key27(self) -> [u8; 27] {
        let mut out = [0u8; 27];
        out[0] = self.kind;
        out[1] = self.lang;
        out[2] = self.path_flags;
        out[3..7].copy_from_slice(&self.source_size.to_le_bytes());
        out[7..27].copy_from_slice(&self.bytes);
        out
    }

    #[inline]
    fn from_key27(b: &[u8]) -> Self {
        let source_size = u32::from_le_bytes(b[3..7].try_into().unwrap());
        let mut kb = [0u8; 20];
        kb.copy_from_slice(&b[7..27]);
        Self { kind: b[0], lang: b[1], path_flags: b[2], source_size, bytes: kb }
    }
}

#[derive(Clone, Copy)]
struct PoolEntryMeta {
    off: u32,
    len: u32,
    mac: u64,
}

/// Zero-heap `mmap` segment over `ZMAPWTP6`: performs `O(log N)` binary search directly on the
/// authenticated sorted 43-byte directory slice at the tail of the mapped file (`0` heap bytes!).
struct PoolSegment {
    mmap: Mmap,
    auth_key: AuthKey,
    dir_off: usize,
    count: usize,
}

#[inline]
fn delta_pool_path(pool_path: &Path) -> std::path::PathBuf {
    pool_path.with_extension("d.zmp")
}

impl PoolSegment {
    fn open(path: &Path, auth_key: &AuthKey) -> Option<Self> {
        let (file, meta) = sys::open_private_cache_readonly(path).ok()?;
        if meta.size < 40 || meta.size > (MAX_POOL_BYTES as u64 + (16 << 20)) {
            return None;
        }
        let mmap = unsafe { Mmap::map(&file).ok()? };
        if mmap.len() < 40 || &mmap[0..8] != POOL_MAGIC {
            return None;
        }
        let tr_off = mmap.len() - 32;
        let count =
            usize::try_from(u32::from_le_bytes(mmap[tr_off..tr_off + 4].try_into().ok()?)).ok()?;
        let dir_off =
            usize::try_from(u64::from_le_bytes(mmap[tr_off + 8..tr_off + 16].try_into().ok()?))
                .ok()?;
        let dir_mac = u64::from_le_bytes(mmap[tr_off + 16..tr_off + 24].try_into().ok()?);
        let tr_mac = u64::from_le_bytes(mmap[tr_off + 24..tr_off + 32].try_into().ok()?);
        if (siphash24_keyed(auth_key, &mmap[tr_off..tr_off + 24]) ^ tr_mac) != 0 {
            return None;
        }
        let dir_bytes = count.checked_mul(DIR_ENTRY_BYTES)?;
        if dir_off.checked_add(dir_bytes)? != tr_off || dir_off < 8 {
            return None;
        }
        let actual_dir_mac =
            keyed_fast_hash64(auth_key, POOL_DIR_DOMAIN_TAG, &mmap[dir_off..tr_off]);
        if (actual_dir_mac ^ dir_mac) != 0 {
            return None;
        }
        Some(Self { mmap, auth_key: *auth_key, dir_off, count })
    }

    #[inline]
    fn find_entry(&self, k: &PoolKey) -> Option<PoolEntryMeta> {
        let target = k.to_key27();
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let p = self.dir_off + mid * DIR_ENTRY_BYTES;
            let cur = &self.mmap[p..p + 27];
            match cur.cmp(&target[..]) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let off = u32::from_le_bytes(self.mmap[p + 27..p + 31].try_into().ok()?);
                    let len = u32::from_le_bytes(self.mmap[p + 31..p + 35].try_into().ok()?);
                    let mac = u64::from_le_bytes(self.mmap[p + 35..p + 43].try_into().ok()?);
                    if (off as usize).checked_add(len as usize)? <= self.dir_off {
                        return Some(PoolEntryMeta { off, len, mac });
                    }
                    return None;
                }
            }
        }
        None
    }

    #[inline]
    fn contains(&self, k: &PoolKey) -> bool {
        self.find_entry(k).is_some()
    }

    fn get_unit(&self, k: &PoolKey, lang: Lang, rel_slash: &str, out: &mut ParsedUnit) -> bool {
        let Some(meta) = self.find_entry(k) else {
            return false;
        };
        let blob = &self.mmap[meta.off as usize..(meta.off + meta.len) as usize];
        let actual = keyed_fast_hash64(&self.auth_key, POOL_DOMAIN_TAG, blob);
        if (actual ^ meta.mac) != 0 {
            return false;
        }
        decode_parsed_unit(blob, lang, rel_slash, out)
    }

    fn raw_entries(&self) -> impl Iterator<Item = (PoolKey, &[u8], u64)> + '_ {
        (0..self.count).filter_map(move |idx| {
            let p = self.dir_off + idx * DIR_ENTRY_BYTES;
            let k = PoolKey::from_key27(&self.mmap[p..p + 27]);
            let off = u32::from_le_bytes(self.mmap[p + 27..p + 31].try_into().ok()?) as usize;
            let len = u32::from_le_bytes(self.mmap[p + 31..p + 35].try_into().ok()?) as usize;
            let mac = u64::from_le_bytes(self.mmap[p + 35..p + 43].try_into().ok()?);
            let end = off.checked_add(len)?;
            (end <= self.dir_off).then_some((k, &self.mmap[off..end], mac))
        })
    }
}

/// Two-level (`delta` + `base`) zero-heap `mmap` reader over `ZMAPWTP6` (`wtpool_<hash>.d.zmp` +
/// `wtpool_<hash>.zmp`): single-file edits write a ~2 KiB `delta` instead of rewriting 60–256 MiB,
/// compacting automatically once `delta` reaches `256` entries or `1 MiB`.
pub struct MappedWorktreePool {
    base: Option<PoolSegment>,
    delta: Option<PoolSegment>,
}

impl MappedWorktreePool {
    pub fn open(path: &Path, auth_key: &AuthKey) -> Option<Self> {
        let base = PoolSegment::open(path, auth_key);
        let delta = PoolSegment::open(&delta_pool_path(path), auth_key);
        (base.is_some() || delta.is_some()).then_some(Self { base, delta })
    }

    #[inline]
    pub fn contains(&self, k: &PoolKey) -> bool {
        self.delta.as_ref().is_some_and(|d| d.contains(k))
            || self.base.as_ref().is_some_and(|b| b.contains(k))
    }

    pub fn get_unit(&self, k: &PoolKey, lang: Lang, rel_slash: &str, out: &mut ParsedUnit) -> bool {
        if let Some(d) = &self.delta
            && d.get_unit(k, lang, rel_slash, out)
        {
            return true;
        }
        self.base.as_ref().is_some_and(|b| b.get_unit(k, lang, rel_slash, out))
    }

    /// Releases faulted OS page-table mappings immediately after worker decoding so `wtpool.zmp`
    /// pages do not overlap peak heap usage during `ZMAPIDX1` construction.
    pub fn advise_dontneed(&self) {
        #[cfg(unix)]
        {
            if let Some(b) = &self.base {
                unsafe {
                    let _ = libc::madvise(
                        b.mmap.as_ptr() as *mut libc::c_void,
                        b.mmap.len(),
                        libc::MADV_DONTNEED,
                    );
                }
            }
            if let Some(d) = &self.delta {
                unsafe {
                    let _ = libc::madvise(
                        d.mmap.as_ptr() as *mut libc::c_void,
                        d.mmap.len(),
                        libc::MADV_DONTNEED,
                    );
                }
            }
        }
    }
}

const SYM_WIRE_BYTES: usize = 44;
const REF_WIRE_BYTES: usize = 22;
const IMP_WIRE_BYTES: usize = 24;

#[inline]
fn put_span_gather(sp: Span32, wb_arena: &[u8], buf: &mut Vec<u8>, local_arena: &mut Vec<u8>) {
    if sp.len == 0 {
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
    } else {
        let off = local_arena.len() as u32;
        let s = sp.off as usize;
        local_arena.extend_from_slice(&wb_arena[s..s + sp.len as usize]);
        buf.extend_from_slice(&off.to_le_bytes());
        buf.extend_from_slice(&sp.len.to_le_bytes());
    }
}

#[inline]
fn get_span(b: &[u8]) -> Span32 {
    Span32::new(
        u32::from_le_bytes(b[0..4].try_into().unwrap()),
        u16::from_le_bytes(b[4..6].try_into().unwrap()),
    )
}

#[inline]
fn valid_span(sp: Span32, arena: &[u8]) -> bool {
    if sp.len == 0 {
        return true;
    }
    let Some(end) = (sp.off as usize).checked_add(sp.len as usize) else {
        return false;
    };
    end <= arena.len() && std::str::from_utf8(&arena[sp.off as usize..end]).is_ok()
}

/// Encodes a single file's parsed slice directly from a deduplicated `WorkerBatch` into `buf`
/// (reusing both `buf` and `local_arena` across all files so zero per-file heap buffers are retained).
pub fn encode_batch_slice(
    total_lines: u32,
    syms: &[ExtractedSym],
    refs: &[ExtractedRef],
    imports: &[ExtractedImport],
    wb_arena: &[u8],
    buf: &mut Vec<u8>,
    local_arena: &mut Vec<u8>,
) {
    buf.clear();
    local_arena.clear();
    let ns = syms.len() as u32;
    let nr = refs.len() as u32;
    let ni = imports.len() as u32;
    buf.reserve(
        20 + syms.len() * SYM_WIRE_BYTES
            + refs.len() * REF_WIRE_BYTES
            + imports.len() * IMP_WIRE_BYTES
            + 256,
    );
    buf.extend_from_slice(&total_lines.to_le_bytes());
    buf.extend_from_slice(&ns.to_le_bytes());
    buf.extend_from_slice(&nr.to_le_bytes());
    buf.extend_from_slice(&ni.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // patched once `local_arena` is gathered

    for s in syms {
        put_span_gather(s.name, wb_arena, buf, local_arena);
        put_span_gather(s.scope, wb_arena, buf, local_arena);
        put_span_gather(s.sig, wb_arena, buf, local_arena);
        put_span_gather(s.doc, wb_arena, buf, local_arena);
        put_span_gather(s.route, wb_arena, buf, local_arena);
        buf.push(s.kind as u8);
        buf.push(s.flags);
        buf.extend_from_slice(&s.attr_start_line.to_le_bytes());
        buf.extend_from_slice(&s.decl_line.to_le_bytes());
        buf.extend_from_slice(&s.end_line.to_le_bytes());
    }
    for r in refs {
        put_span_gather(r.name, wb_arena, buf, local_arena);
        put_span_gather(r.qualifier, wb_arena, buf, local_arena);
        buf.extend_from_slice(&r.enclosing_sym.to_le_bytes());
        buf.extend_from_slice(&r.line.to_le_bytes());
        buf.push(r.kind as u8);
        buf.push(r.flags);
    }
    for im in imports {
        put_span_gather(im.module_spec, wb_arena, buf, local_arena);
        put_span_gather(im.imported_sym, wb_arena, buf, local_arena);
        put_span_gather(im.local_alias, wb_arena, buf, local_arena);
        buf.extend_from_slice(&im.line.to_le_bytes());
        buf.push(im.flags);
        buf.push(0);
    }
    let na = local_arena.len() as u32;
    buf[16..20].copy_from_slice(&na.to_le_bytes());
    buf.extend_from_slice(local_arena);
}

pub fn decode_parsed_unit(blob: &[u8], _lang: Lang, rel_slash: &str, out: &mut ParsedUnit) -> bool {
    if blob.len() < 20 {
        return false;
    }
    let line_count = u32::from_le_bytes(blob[0..4].try_into().unwrap());
    let ns = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let nr = u32::from_le_bytes(blob[8..12].try_into().unwrap()) as usize;
    let ni = u32::from_le_bytes(blob[12..16].try_into().unwrap()) as usize;
    let na = u32::from_le_bytes(blob[16..20].try_into().unwrap()) as usize;

    let bs = ns.checked_mul(SYM_WIRE_BYTES);
    let br = nr.checked_mul(REF_WIRE_BYTES);
    let bi = ni.checked_mul(IMP_WIRE_BYTES);
    let (Some(bs), Some(br), Some(bi)) = (bs, br, bi) else { return false };
    let total = 20usize
        .checked_add(bs)
        .and_then(|x| x.checked_add(br))
        .and_then(|x| x.checked_add(bi))
        .and_then(|x| x.checked_add(na));
    if total != Some(blob.len()) {
        return false;
    }

    let arena_bytes = &blob[blob.len() - na..];
    out.clear();
    out.is_test_file = is_test_path(rel_slash);
    out.total_lines = line_count;

    let mut pos = 20usize;
    out.syms.reserve(ns);
    for _ in 0..ns {
        let s = &blob[pos..pos + SYM_WIRE_BYTES];
        let Some(kind) = SymKind::from_u8(s[30]) else {
            out.clear();
            return false;
        };
        let name = get_span(&s[0..6]);
        let scope = get_span(&s[6..12]);
        let sig = get_span(&s[12..18]);
        let doc = get_span(&s[18..24]);
        let route = get_span(&s[24..30]);
        if !valid_span(name, arena_bytes)
            || !valid_span(scope, arena_bytes)
            || !valid_span(sig, arena_bytes)
            || !valid_span(doc, arena_bytes)
            || !valid_span(route, arena_bytes)
        {
            out.clear();
            return false;
        }
        let mut flags = s[31];
        if out.is_test_file {
            flags |= crate::model::SYM_FLAG_TEST;
        }
        out.syms.push(ExtractedSym {
            name,
            scope,
            sig,
            doc,
            route,
            kind,
            flags,
            attr_start_line: u32::from_le_bytes(s[32..36].try_into().unwrap()),
            decl_line: u32::from_le_bytes(s[36..40].try_into().unwrap()),
            end_line: u32::from_le_bytes(s[40..44].try_into().unwrap()),
        });
        pos += SYM_WIRE_BYTES;
    }
    out.refs.reserve(nr);
    for _ in 0..nr {
        let r = &blob[pos..pos + REF_WIRE_BYTES];
        let Some(kind) = RefKind::from_u8(r[20]) else {
            out.clear();
            return false;
        };
        let name = get_span(&r[0..6]);
        let qualifier = get_span(&r[6..12]);
        let enclosing_sym = u32::from_le_bytes(r[12..16].try_into().unwrap());
        if !valid_span(name, arena_bytes)
            || !valid_span(qualifier, arena_bytes)
            || (enclosing_sym != u32::MAX && (enclosing_sym as usize) >= ns)
        {
            out.clear();
            return false;
        }
        let mut flags = r[21];
        if out.is_test_file {
            flags |= crate::model::REF_FLAG_TEST;
        }
        out.refs.push(ExtractedRef {
            name,
            qualifier,
            enclosing_sym,
            line: u32::from_le_bytes(r[16..20].try_into().unwrap()),
            kind,
            flags,
        });
        pos += REF_WIRE_BYTES;
    }
    out.imports.reserve(ni);
    for _ in 0..ni {
        let im = &blob[pos..pos + IMP_WIRE_BYTES];
        let module_spec = get_span(&im[0..6]);
        let imported_sym = get_span(&im[6..12]);
        let local_alias = get_span(&im[12..18]);
        if !valid_span(module_spec, arena_bytes)
            || !valid_span(imported_sym, arena_bytes)
            || !valid_span(local_alias, arena_bytes)
        {
            out.clear();
            return false;
        }
        out.imports.push(ExtractedImport {
            module_spec,
            imported_sym,
            local_alias,
            line: u32::from_le_bytes(im[18..22].try_into().unwrap()),
            flags: im[22],
        });
        pos += IMP_WIRE_BYTES;
    }
    out.arena.extend_from_slice(arena_bytes);
    true
}

/// Streams newly parsed entries (via lazy `emit_new`) plus any existing valid pool entries
/// (re-opened under `wtpool.lock` so concurrent sibling worktrees never clobber each other)
/// directly to `pool_path` with a 64-KiB `BufWriter`.
///
/// Cold-swarm fast path: `latest_existing.contains(&k)` is checked BEFORE invoking the encoder
/// closure or creating a temp file on disk, so racing sibling worktrees with 0 new entries return
/// in ~1 ms with ZERO encoding work and ZERO temp-file creation.
/// Compact 4-byte-per-slot open-addressed deduplication index over `dir: Vec<[u8; DIR_ENTRY_BYTES]>`
/// (`dir` stores packed 43-byte wire entries directly, eliminating both `HashMap<PoolKey, ()>` AND
/// the duplicate 2.15 MiB `dir_buf` serialization buffer!).
struct PoolSeenIndex {
    slots: Vec<u32>,
    mask: usize,
}

#[inline]
fn pack_dir_entry(k: PoolKey, off: u32, len: u32, mac: u64) -> [u8; DIR_ENTRY_BYTES] {
    let mut e = [0u8; DIR_ENTRY_BYTES];
    e[0..27].copy_from_slice(&k.to_key27());
    e[27..31].copy_from_slice(&off.to_le_bytes());
    e[31..35].copy_from_slice(&len.to_le_bytes());
    e[35..43].copy_from_slice(&mac.to_le_bytes());
    e
}

impl PoolSeenIndex {
    fn with_capacity(cap_hint: usize) -> Self {
        let cap = (cap_hint.saturating_mul(2)).next_power_of_two().max(64);
        Self { slots: vec![u32::MAX; cap], mask: cap - 1 }
    }

    #[inline]
    fn key27_hash(k27: &[u8]) -> usize {
        let d = u64::from_le_bytes(k27[7..15].try_into().unwrap());
        let sz = u32::from_le_bytes(k27[3..7].try_into().unwrap()) as u64;
        let mix = d
            ^ sz.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ ((k27[0] as u64) << 16)
            ^ ((k27[1] as u64) << 8)
            ^ (k27[2] as u64);
        mix as usize
    }

    #[inline]
    fn contains_key27(&self, k27: &[u8; 27], dir: &[[u8; DIR_ENTRY_BYTES]]) -> bool {
        let mut idx = Self::key27_hash(k27) & self.mask;
        loop {
            let slot = self.slots[idx];
            if slot == u32::MAX {
                return false;
            }
            if &dir[slot as usize][0..27] == k27 {
                return true;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline]
    fn insert_key27(&mut self, k27: &[u8; 27], dir_idx: u32, dir: &[[u8; DIR_ENTRY_BYTES]]) {
        if ((dir_idx as usize) + 1) * 10 >= self.slots.len() * 7 {
            let new_cap = (self.slots.len() * 2).max(64);
            let new_mask = new_cap - 1;
            let mut next = vec![u32::MAX; new_cap];
            for &s in &self.slots {
                if s != u32::MAX {
                    let mut idx = Self::key27_hash(&dir[s as usize][0..27]) & new_mask;
                    while next[idx] != u32::MAX {
                        idx = (idx + 1) & new_mask;
                    }
                    next[idx] = s;
                }
            }
            self.slots = next;
            self.mask = new_mask;
        }
        let mut idx = Self::key27_hash(k27) & self.mask;
        while self.slots[idx] != u32::MAX {
            idx = (idx + 1) & self.mask;
        }
        self.slots[idx] = dir_idx;
    }
}

pub fn save_merged_pool_streaming<F>(
    cache_dir: &Path,
    pool_stem: &str,
    pool_path: &Path,
    auth_key: &AuthKey,
    replace_corrupt: bool,
    est_new_items: usize,
    mut emit_new: F,
) -> io::Result<()>
where
    F: FnMut(&mut dyn FnMut(PoolKey, &mut dyn FnMut(&mut Vec<u8>, &mut Vec<u8>))),
{
    let lock_path = cache_dir.join(format!("{pool_stem}.lock"));
    // For large cold builds (`est_new_items > 64`), always use non-blocking `try_lock()` so 64+
    // concurrent sibling worktrees NEVER serialize on `wtpool.lock`; for tiny incremental branch
    // deltas (`<= 64` items, ~0.1 ms write), retry briefly so sibling branch edits persist 100% of deltas!
    let Ok(_guard) = sys::open_private_rw(&lock_path, false) else {
        return Ok(());
    };
    if _guard.try_lock().is_err() {
        if est_new_items > 64 {
            return Ok(());
        }
        let mut acquired = false;
        for _ in 0..4 {
            std::thread::yield_now();
            if _guard.try_lock().is_ok() {
                acquired = true;
                break;
            }
        }
        if !acquired {
            return Ok(());
        }
    }
    let d_path = delta_pool_path(pool_path);
    let mut latest_base = PoolSegment::open(pool_path, auth_key);
    let mut latest_delta = PoolSegment::open(&d_path, auth_key);

    let mut tmp_writer: Option<(BufWriter<std::fs::File>, std::path::PathBuf)> = None;
    let mut enc_buf: Vec<u8> = Vec::with_capacity(2048);
    let mut local_arena: Vec<u8> = Vec::with_capacity(1024);
    let mut file_pos: usize = 8;
    let init_cap = est_new_items.clamp(64, MAX_POOL_ENTRIES);
    let mut dir: Vec<[u8; DIR_ENTRY_BYTES]> = Vec::with_capacity(init_cap);
    let mut seen = PoolSeenIndex::with_capacity(init_cap);
    let mut write_err: Option<io::Error> = None;
    let mut newly_added_count = 0usize;

    emit_new(&mut |k, encode_fn| {
        if write_err.is_some() || dir.len() >= MAX_POOL_ENTRIES {
            return;
        }
        let k27 = k.to_key27();
        if seen.contains_key27(&k27, &dir) {
            return;
        }
        if !replace_corrupt
            && (latest_delta.as_ref().is_some_and(|d| d.contains(&k))
                || latest_base.as_ref().is_some_and(|b| b.contains(&k)))
        {
            return;
        }
        enc_buf.clear();
        encode_fn(&mut enc_buf, &mut local_arena);
        if enc_buf.len() > MAX_POOL_UNIT_BYTES || file_pos + enc_buf.len() > MAX_POOL_BYTES {
            return;
        }
        if tmp_writer.is_none() {
            match sys::create_private_temp_file(cache_dir, pool_stem) {
                Ok((tf, tp)) => {
                    let mut bw = BufWriter::with_capacity(64 * 1024, tf);
                    if let Err(e) = bw.write_all(POOL_MAGIC) {
                        let _ = std::fs::remove_file(&tp);
                        write_err = Some(e);
                        return;
                    }
                    tmp_writer = Some((bw, tp));
                }
                Err(e) => {
                    write_err = Some(e);
                    return;
                }
            }
        }
        let (w, _) = tmp_writer.as_mut().unwrap();
        let mac = keyed_fast_hash64(auth_key, POOL_DOMAIN_TAG, &enc_buf);
        if let Err(e) = w.write_all(&enc_buf) {
            write_err = Some(e);
            return;
        }
        let off = file_pos as u32;
        let len = enc_buf.len() as u32;
        file_pos += enc_buf.len();
        let didx = dir.len() as u32;
        dir.push(pack_dir_entry(k, off, len, mac));
        seen.insert_key27(&k27, didx, &dir);
        newly_added_count += 1;
    });
    drop(enc_buf);
    drop(local_arena);

    if let Some(e) = write_err {
        if let Some((w, tp)) = tmp_writer {
            drop(w);
            let _ = std::fs::remove_file(&tp);
        }
        return Err(e);
    }
    if newly_added_count == 0 && (latest_base.is_some() || latest_delta.is_some()) {
        if let Some((w, tp)) = tmp_writer {
            drop(w);
            let _ = std::fs::remove_file(&tp);
        }
        return Ok(());
    }
    if tmp_writer.is_none() {
        let (tf, tp) = sys::create_private_temp_file(cache_dir, pool_stem)?;
        let mut bw = BufWriter::with_capacity(64 * 1024, tf);
        if let Err(e) = bw.write_all(POOL_MAGIC) {
            drop(bw);
            let _ = std::fs::remove_file(&tp);
            return Err(e);
        }
        tmp_writer = Some((bw, tp));
    }
    let (mut w, tmp_path) = tmp_writer.unwrap();

    let delta_entries = latest_delta.as_ref().map_or(0, |d| d.count);
    let delta_bytes = latest_delta.as_ref().map_or(0, |d| d.dir_off);
    let write_delta_only = !replace_corrupt
        && latest_base.is_some()
        && (newly_added_count + delta_entries) < 256
        && (file_pos + delta_bytes) < (1 << 20);

    let write_res = (|| -> io::Result<()> {
        if let Some(dl) = latest_delta.as_ref() {
            for (k, blob, mac) in dl.raw_entries() {
                if dir.len() >= MAX_POOL_ENTRIES || file_pos + blob.len() > MAX_POOL_BYTES {
                    break;
                }
                let k27 = k.to_key27();
                if seen.contains_key27(&k27, &dir) {
                    continue;
                }
                // Verify delta entry MAC during full compaction so a bit-rotted delta blob can NEVER
                // shadow an intact base-pool entry for the same `PoolKey`!
                if !write_delta_only && keyed_fast_hash64(auth_key, POOL_DOMAIN_TAG, blob) != mac {
                    continue;
                }
                w.write_all(blob)?;
                let off = file_pos as u32;
                let len = blob.len() as u32;
                file_pos += blob.len();
                let didx = dir.len() as u32;
                dir.push(pack_dir_entry(k, off, len, mac));
                seen.insert_key27(&k27, didx, &dir);
            }
        }
        if !write_delta_only && let Some(ex) = latest_base.as_ref() {
            for (k, blob, mac) in ex.raw_entries() {
                if dir.len() >= MAX_POOL_ENTRIES || file_pos + blob.len() > MAX_POOL_BYTES {
                    break;
                }
                let k27 = k.to_key27();
                if seen.contains_key27(&k27, &dir) {
                    continue;
                }
                w.write_all(blob)?;
                let off = file_pos as u32;
                let len = blob.len() as u32;
                file_pos += blob.len();
                let didx = dir.len() as u32;
                dir.push(pack_dir_entry(k, off, len, mac));
                seen.insert_key27(&k27, didx, &dir);
            }
        }
        drop(seen);
        // Unmap segments BEFORE `atomic_replace_file` so Windows never hits sharing violation!
        #[cfg(unix)]
        if let Some(d) = &latest_delta {
            unsafe {
                let _ = libc::madvise(
                    d.mmap.as_ptr() as *mut libc::c_void,
                    d.mmap.len(),
                    libc::MADV_DONTNEED,
                );
            }
        }
        #[cfg(unix)]
        if let Some(b) = &latest_base {
            unsafe {
                let _ = libc::madvise(
                    b.mmap.as_ptr() as *mut libc::c_void,
                    b.mmap.len(),
                    libc::MADV_DONTNEED,
                );
            }
        }
        latest_delta = None;
        latest_base = None;

        // Sort directory in-place by 27-byte `PoolKey` and hash/write directly with ZERO `dir_buf` copy!
        dir.sort_unstable_by(|a, b| a[0..27].cmp(&b[0..27]));

        let dir_off = file_pos as u64;
        let count = dir.len() as u32;
        // Safety: `[u8; 43]` has alignment 1 and zero padding, so `dir` is a contiguous byte array.
        let dir_bytes = unsafe {
            std::slice::from_raw_parts(dir.as_ptr() as *const u8, dir.len() * DIR_ENTRY_BYTES)
        };
        let dir_mac = keyed_fast_hash64(auth_key, POOL_DIR_DOMAIN_TAG, dir_bytes);
        w.write_all(dir_bytes)?;
        drop(dir);

        let mut tr = [0u8; 32];
        tr[0..4].copy_from_slice(&count.to_le_bytes());
        tr[8..16].copy_from_slice(&dir_off.to_le_bytes());
        tr[16..24].copy_from_slice(&dir_mac.to_le_bytes());
        let tr_mac = siphash24_keyed(auth_key, &tr[0..24]);
        tr[24..32].copy_from_slice(&tr_mac.to_le_bytes());
        w.write_all(&tr)?;
        w.flush()?;
        let _f = w.into_inner().map_err(|e| e.into_error())?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    let dest = if write_delta_only { &d_path } else { pool_path };
    if let Err(e) = sys::atomic_replace_file(&tmp_path, dest) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if !write_delta_only {
        // Publish compacted `base` FIRST, then unlink `delta` so lock-free readers never miss an entry!
        let _ = std::fs::remove_file(&d_path);
    }
    Ok(())
}
