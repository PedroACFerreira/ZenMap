//! Parallel multi-core index builder with flat per-worker arenas, 1-hop parent-FD file reads,
//! flat identity-hashed string interner, streamed `DiskRef` output (`0` `Vec<DiskRef>` RAM),
//! 2-pass `O(N)` counting-scatter posting tables, PageRank scoring, and `ZMAPIDX1` output.

use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
};

use crate::{
    auth::{AuthKey, content_fp20, fnv1a_64},
    git::{WorkspaceInfo, match_clean_git_oids_streaming, walk_workspace_tree},
    index::{
        format::{
            ARCH_TAG, DiskDepEdge, DiskFile, DiskRef, DiskSym, FILE_FLAG_DIRTY, FILE_FLAG_TEST,
            HashPostingSlot, INDEX_MAGIC, INDEX_VERSION, IndexTrailer, PagedIndexWriter,
            SectionLoc, non_zero_hash,
        },
        pool::{
            KEY_CONTENT_FP, KEY_GIT_OID, MappedWorktreePool, PoolKey, encode_batch_slice,
            save_merged_pool_streaming,
        },
        resolve::{ModuleResolver, U64U32Map, compute_pagerank_milli},
    },
    model::{
        ExtractedImport, ExtractedRef, ExtractedSym, ParsedUnit, RefKind, SYM_FLAG_EXPORTED,
        SYM_FLAG_MOCK, SYM_FLAG_PROTOTYPE, SYM_FLAG_TEST, Span32, is_test_path,
        truncate_utf8_bytes,
    },
    scan::{ScannerScratch, scan_source_prechecked},
    simd::is_likely_binary,
    sys,
};

const SLICE_FLAG_TEST: u8 = 1;
const SLICE_FLAG_TORN: u8 = 2;
const SLICE_FLAG_HAS_META: u8 = 8;
const SLICE_FLAG_GIT_CLEAN: u8 = 16;

#[derive(Clone, Copy, Default)]
struct BatchSlice {
    worker_id: u16,
    flags: u8,
    _pad: u8,
    line_count: u32,
    racy_tag: u32,
    sym_off: u32,
    sym_len: u32,
    ref_off: u32,
    ref_len: u32,
    imp_off: u32,
    imp_len: u32,
}

const WORKER_MEMO_SLOTS: usize = 1024;
const WORKER_MEMO_MASK: usize = WORKER_MEMO_SLOTS - 1;

struct WorkerBatch {
    files: Vec<(u32, BatchSlice)>,
    syms: Vec<ExtractedSym>,
    refs: Vec<ExtractedRef>,
    imports: Vec<ExtractedImport>,
    arena: Vec<u8>,
    memo: Vec<(u32, Span32)>,
    new_pool_items: Vec<(u32, PoolKey)>,
    meta_overrides: Vec<(u32, sys::FileMeta)>,
    binary_racy_tags: Vec<(u32, u32)>,
    pool_hits: usize,
    had_corrupt_pool_hit: bool,
}

impl WorkerBatch {
    fn with_file_estimate(est_files: usize) -> Self {
        let f = est_files.min(512);
        Self {
            files: Vec::with_capacity(f),
            syms: Vec::with_capacity(f * 3),
            refs: Vec::with_capacity(f * 2),
            imports: Vec::with_capacity(f),
            arena: Vec::with_capacity(f * 32),
            memo: vec![(0u32, Span32::default()); WORKER_MEMO_SLOTS],
            new_pool_items: Vec::new(),
            meta_overrides: Vec::new(),
            binary_racy_tags: Vec::new(),
            pool_hits: 0,
            had_corrupt_pool_hit: false,
        }
    }

    #[inline]
    fn intern_span(&mut self, u_arena: &[u8], sp: Span32, dedup: bool) -> Span32 {
        if sp.len == 0 {
            return Span32::default();
        }
        let s = &u_arena[sp.off as usize..sp.off as usize + sp.len as usize];
        if dedup && s.len() <= 64 {
            let h64 = fnv1a_64(s);
            let tag = ((h64 >> 32) as u32) ^ (h64 as u32) | 1;
            let slot = (h64 as usize) & WORKER_MEMO_MASK;
            let (m_tag, m_sp) = self.memo[slot];
            if m_tag == tag
                && (m_sp.len as usize) == s.len()
                && &self.arena[m_sp.off as usize..m_sp.off as usize + s.len()] == s
            {
                return m_sp;
            }
            let Some(off) = u32::try_from(self.arena.len()).ok() else {
                return Span32::default();
            };
            if self.arena.len().saturating_add(s.len()) > u32::MAX as usize {
                return Span32::default();
            }
            self.arena.extend_from_slice(s);
            let out = Span32::new(off, sp.len);
            self.memo[slot] = (tag, out);
            return out;
        }
        let Some(off) = u32::try_from(self.arena.len()).ok() else {
            return Span32::default();
        };
        if self.arena.len().saturating_add(s.len()) > u32::MAX as usize {
            return Span32::default();
        }
        self.arena.extend_from_slice(s);
        Span32::new(off, sp.len)
    }

    #[allow(clippy::too_many_arguments)]
    fn append_unit(
        &mut self,
        file_id: u32,
        worker_id: u16,
        u: &ParsedUnit,
        new_pool_key: Option<PoolKey>,
        meta_override: Option<sys::FileMeta>,
        torn_during_read: bool,
        git_clean: bool,
        racy_tag: u32,
    ) {
        let ua = &u.arena[..];
        let sym_off = self.syms.len() as u32;
        self.syms.reserve(u.syms.len());
        for s in &u.syms {
            let name = self.intern_span(ua, s.name, true);
            let scope = self.intern_span(ua, s.scope, true);
            let sig = self.intern_span(ua, s.sig, true);
            let doc = self.intern_span(ua, s.doc, false);
            let route = self.intern_span(ua, s.route, true);
            self.syms.push(ExtractedSym {
                name,
                scope,
                sig,
                doc,
                route,
                kind: s.kind,
                flags: s.flags,
                attr_start_line: s.attr_start_line,
                decl_line: s.decl_line,
                end_line: s.end_line,
            });
        }
        let ref_off = self.refs.len() as u32;
        self.refs.reserve(u.refs.len());
        for r in &u.refs {
            let name = self.intern_span(ua, r.name, true);
            let qualifier = self.intern_span(ua, r.qualifier, true);
            self.refs.push(ExtractedRef {
                name,
                qualifier,
                enclosing_sym: r.enclosing_sym,
                line: r.line,
                kind: r.kind,
                flags: r.flags,
            });
        }
        let imp_off = self.imports.len() as u32;
        self.imports.reserve(u.imports.len());
        for im in &u.imports {
            let module_spec = self.intern_span(ua, im.module_spec, true);
            let imported_sym = self.intern_span(ua, im.imported_sym, true);
            let local_alias = self.intern_span(ua, im.local_alias, true);
            self.imports.push(ExtractedImport {
                module_spec,
                imported_sym,
                local_alias,
                line: im.line,
                flags: im.flags,
            });
        }
        let slice_idx = self.files.len() as u32;
        let mut flags = if u.is_test_file { SLICE_FLAG_TEST } else { 0 };
        if torn_during_read {
            flags |= SLICE_FLAG_TORN;
        }
        if git_clean {
            flags |= SLICE_FLAG_GIT_CLEAN;
        }
        if let Some(pk) = new_pool_key {
            self.new_pool_items.push((slice_idx, pk));
        }
        if let Some(mo) = meta_override {
            flags |= SLICE_FLAG_HAS_META;
            self.meta_overrides.push((slice_idx, mo));
        }
        self.files.push((
            file_id,
            BatchSlice {
                worker_id,
                flags,
                _pad: 0,
                line_count: u.total_lines,
                racy_tag,
                sym_off,
                sym_len: u.syms.len() as u32,
                ref_off,
                ref_len: u.refs.len() as u32,
                imp_off,
                imp_len: u.imports.len() as u32,
            },
        ));
    }

    #[inline]
    fn str_at(&self, sp: Span32) -> &str {
        if sp.len == 0 {
            ""
        } else {
            let b = &self.arena[sp.off as usize..sp.off as usize + sp.len as usize];
            std::str::from_utf8(b).unwrap_or("")
        }
    }
}

/// Flat open-addressed string deduplication table reusing precomputed `fnv1a_64` hashes
/// (eliminates 2M+ redundant `SipHash-1-3` hashes during arena interning!).
struct ArenaInterner {
    buf: Vec<u8>,
    slots: Vec<(u64, Span32)>,
    mask: usize,
    count: usize,
}

impl ArenaInterner {
    fn with_capacity(bytes_cap: usize, sym_cap: usize) -> Self {
        let cap = (sym_cap.saturating_mul(2)).next_power_of_two().max(64);
        Self {
            buf: Vec::with_capacity(bytes_cap),
            slots: vec![(0u64, Span32::default()); cap],
            mask: cap - 1,
            count: 0,
        }
    }

    fn clear_table(&mut self) {
        self.slots = Vec::new();
        self.mask = 0;
        self.count = 0;
    }

    #[inline]
    fn maybe_grow(&mut self) {
        if (self.count + 1) * 10 >= self.slots.len() * 7 {
            let new_cap = (self.slots.len() * 2).max(64);
            let new_mask = new_cap - 1;
            let mut next = vec![(0u64, Span32::default()); new_cap];
            for &(k, sp) in &self.slots {
                if k != 0 {
                    let mut idx = (k as usize) & new_mask;
                    while next[idx].0 != 0 {
                        idx = (idx + 1) & new_mask;
                    }
                    next[idx] = (k, sp);
                }
            }
            self.slots = next;
            self.mask = new_mask;
        }
    }

    #[inline]
    fn intern_with_hash(&mut self, s: &str, h: u64) -> Span32 {
        let b = s.as_bytes();
        if b.is_empty() {
            return Span32::default();
        }
        let b = truncate_utf8_bytes(b, u16::MAX as usize);
        if b.len() <= 64 && h != 0 {
            self.maybe_grow();
            let mut idx = (h as usize) & self.mask;
            loop {
                let (k, sp) = self.slots[idx];
                if k == 0 {
                    let new_sp = self.push_raw_preclipped(b);
                    if new_sp.len > 0 {
                        self.slots[idx] = (h, new_sp);
                        self.count += 1;
                    }
                    return new_sp;
                }
                if k == h && &self.buf[sp.off as usize..sp.off as usize + sp.len as usize] == b {
                    return sp;
                }
                idx = (idx + 1) & self.mask;
            }
        }
        self.push_raw_preclipped(b)
    }

    #[inline]
    fn intern(&mut self, s: &str, dedup: bool) -> Span32 {
        let b = s.as_bytes();
        if b.is_empty() {
            return Span32::default();
        }
        let b = truncate_utf8_bytes(b, u16::MAX as usize);
        if dedup && b.len() <= 64 {
            return self.intern_with_hash(s, fnv1a_64(b));
        }
        self.push_raw_preclipped(b)
    }

    #[inline]
    fn push_raw_preclipped(&mut self, clipped: &[u8]) -> Span32 {
        let Some(off) = u32::try_from(self.buf.len()).ok() else {
            return Span32::default();
        };
        if self.buf.len().saturating_add(clipped.len()) > u32::MAX as usize {
            return Span32::default();
        }
        self.buf.extend_from_slice(clipped);
        Span32::new(off, clipped.len() as u16)
    }
}

pub fn configured_worker_threads(num_files: usize) -> usize {
    if num_files < 24 {
        return 1;
    }
    sys::worker_threads().min(num_files.div_ceil(16)).max(1)
}

#[derive(Clone, Debug, Default)]
pub struct BuildStats {
    pub files_indexed: usize,
    pub pool_hits: usize,
    pub syms_indexed: usize,
    pub refs_indexed: usize,
}

/// 2-pass `O(N)` counting-scatter open-addressed posting table builder!
/// Eliminates `O(N log N)` random-access `sort_unstable_by` cache misses while preserving
/// exact ascending `id` order inside every hash bucket.
fn build_hash_postings(hashes: &[u64]) -> (Vec<HashPostingSlot>, Vec<u32>) {
    if hashes.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let init_cap = (hashes.len() / 2).next_power_of_two().max(16);
    let mut slots = vec![HashPostingSlot::default(); init_cap];
    let mut mask = init_cap - 1;
    let mut distinct = 0usize;
    let mut valid_total = 0usize;

    // Pass 1: count occurrences per distinct hash key (growing open-addressed `slots` if load > 50%)
    for &h in hashes {
        if h == 0 {
            continue;
        }
        valid_total += 1;
        if (distinct + 1) * 2 > slots.len() {
            let new_cap = slots.len() * 2;
            let new_mask = new_cap - 1;
            let mut next = vec![HashPostingSlot::default(); new_cap];
            for s in &slots {
                if s.key_hash != 0 {
                    let mut idx = (s.key_hash as usize) & new_mask;
                    while next[idx].key_hash != 0 {
                        idx = (idx + 1) & new_mask;
                    }
                    next[idx] = *s;
                }
            }
            slots = next;
            mask = new_mask;
        }
        let mut idx = (h as usize) & mask;
        loop {
            let kh = slots[idx].key_hash;
            if kh == 0 {
                slots[idx] = HashPostingSlot { key_hash: h, start: 0, count: 1 };
                distinct += 1;
                break;
            }
            if kh == h {
                slots[idx].count += 1;
                break;
            }
            idx = (idx + 1) & mask;
        }
    }

    if valid_total == 0 {
        return (Vec::new(), Vec::new());
    }

    // Prefix-sum `start` offsets across slots and reset `count` as write cursor
    let mut cursor = 0u32;
    for s in &mut slots {
        if s.key_hash != 0 {
            s.start = cursor;
            cursor += s.count;
            s.count = 0;
        }
    }

    // Pass 2: scatter `id`s (`0..hashes.len()`) directly into `postings` in ascending `id` order!
    let mut postings = vec![0u32; valid_total];
    for (id, &h) in hashes.iter().enumerate() {
        if h == 0 {
            continue;
        }
        let mut idx = (h as usize) & mask;
        while slots[idx].key_hash != h {
            idx = (idx + 1) & mask;
        }
        let dst = (slots[idx].start + slots[idx].count) as usize;
        postings[dst] = id as u32;
        slots[idx].count += 1;
    }

    (slots, postings)
}

/// Builds a complete authenticated `ZMAPIDX1` workspace index at `cp.index_path` (via atomic temp-rename)
/// and updates the shared worktree pool (`cp.pool_path`) when inside a Git repository.
pub fn build_workspace_index(
    ws: &WorkspaceInfo,
    cp: &super::CachePaths,
    bypass_pool_read: bool,
    auth_key: &AuthKey,
    file_id_tag: u64,
) -> io::Result<BuildStats> {
    sys::enable_eager_munmap();
    let build_start = sys::unix_now_ns();
    let build_start_sec = build_start.0;
    let walked = walk_workspace_tree(ws)?;
    let files = walked.files;
    let visited_dirs = walked.dirs;
    let aux_files = walked.aux_files;
    let git_exclude_metas = walked.git_exclude_metas;

    let num_files = files.len();
    let clean_git_oids: Option<(Vec<[u8; 20]>, Vec<u8>)> = ws
        .git_dir
        .as_deref()
        .and_then(|gd| match_clean_git_oids_streaming(gd, ws.common_git_dir.as_deref(), &files));

    let existing_pool = if bypass_pool_read {
        None
    } else {
        cp.pool_path.as_deref().and_then(|p| MappedWorktreePool::open(p, auth_key))
    };

    let n_threads = configured_worker_threads(num_files);
    let next_idx = AtomicUsize::new(0);
    let save_to_pool = cp.pool_path.is_some() && num_files <= 60_000;
    let root_h = sys::RootDirHandle::open(&ws.root);

    let files_ref = &files;
    let git_oids_ref = clean_git_oids.as_ref();
    let pool_ref = existing_pool.as_ref();
    let next_ref = &next_idx;
    let root_ref = &root_h;

    let est_per_worker = num_files.div_ceil(n_threads.max(1));
    let mut worker_batches: Vec<WorkerBatch> = std::thread::scope(|scope| {
        let run_worker = move |wid: usize| -> WorkerBatch {
            let mut batch = WorkerBatch::with_file_estimate(est_per_worker);
            let mut scratch = ScannerScratch::default();
            let mut unit = ParsedUnit::default();
            let mut read_buf = Vec::with_capacity(64 * 1024);
            let mut dir_cache = sys::ParentDirFdCache::new();
            let min_wall_sec = build_start_sec.min(sys::unix_now_secs() as i64);

            loop {
                let base = next_ref.fetch_add(32, Ordering::Relaxed);
                if base >= files_ref.len() {
                    break;
                }
                let end = (base + 32).min(files_ref.len());
                for (fid, df) in files_ref.iter().enumerate().take(end).skip(base) {
                    unit.clear();

                    let mut clean_oid: Option<[u8; 20]> = None;
                    let mut racy_candidate_oid: Option<[u8; 20]> = None;
                    let mut corrupt_pool_hit = false;
                    if let Some((oids, present)) = git_oids_ref {
                        match present[fid] {
                            crate::git::GIT_OID_CLEAN | crate::git::GIT_OID_CLEAN_SHA256 => {
                                let oid = oids[fid];
                                clean_oid = Some(oid);
                                let is_sha256 =
                                    present[fid] == crate::git::GIT_OID_CLEAN_SHA256;
                                let safe_for_zero_read = !is_sha256
                                    || df.meta.mtime_sec < build_start_sec.saturating_sub(2);
                                if safe_for_zero_read {
                                    let git_pk = PoolKey::new(
                                        KEY_GIT_OID,
                                        df.lang,
                                        &df.rel_slash,
                                        df.meta.size as u32,
                                        oid,
                                    );
                                    if let Some(pool) = pool_ref {
                                        if pool.get_unit(
                                            &git_pk,
                                            df.lang,
                                            &df.rel_slash,
                                            &mut unit,
                                        ) {
                                            batch.pool_hits += 1;
                                            let rtag = if is_sha256 {
                                                crate::git::RACY_TAG_STAT_ONLY
                                            } else {
                                                super::git_oid_racy_tag(&oid)
                                            };
                                            batch.append_unit(
                                                fid as u32,
                                                wid as u16,
                                                &unit,
                                                None,
                                                None,
                                                false,
                                                true,
                                                rtag,
                                            );
                                            continue;
                                        } else if pool.contains(&git_pk) {
                                            corrupt_pool_hit = true;
                                            batch.had_corrupt_pool_hit = true;
                                        }
                                    }
                                }
                            }
                            crate::git::GIT_OID_RACY => {
                                racy_candidate_oid = Some(oids[fid]);
                            }
                            _ => {}
                        }
                    }

                    // 1-hop parent-FD-cached `openat` + zero-memset single-`fstat` read!
                    let (pre_meta, post_meta) = match dir_cache.read_rel_with_hint(
                        root_ref,
                        &df.rel_slash,
                        Some(&df.meta),
                        sys::MAX_SOURCE_FILE_BYTES,
                        &mut read_buf,
                    ) {
                        Ok(pair) => pair,
                        Err(e) => {
                            if !matches!(
                                e.kind(),
                                io::ErrorKind::PermissionDenied
                                    | io::ErrorKind::InvalidData
                                    | io::ErrorKind::InvalidInput
                                    | io::ErrorKind::NotFound
                            ) {
                                unit.is_test_file = is_test_path(&df.rel_slash);
                                unit.total_lines = 0;
                                batch.append_unit(
                                    fid as u32,
                                    wid as u16,
                                    &unit,
                                    None,
                                    None,
                                    true,
                                    false,
                                    crate::git::RACY_TAG_UNVERIFIED,
                                );
                            } else {
                                batch
                                    .binary_racy_tags
                                    .push((fid as u32, crate::git::RACY_TAG_UNREADABLE));
                            }
                            continue;
                        }
                    };
                    let torn = !post_meta.same_version_as(&pre_meta);
                    let unchanged_since_walk = !torn && pre_meta.same_version_as(&df.meta);
                    if !unchanged_since_walk {
                        clean_oid = None;
                    } else if let Some(roid) = racy_candidate_oid
                        && crate::auth::git_blob_sha1(&read_buf) == roid
                    {
                        clean_oid = Some(roid);
                        let git_pk = PoolKey::new(
                            KEY_GIT_OID,
                            df.lang,
                            &df.rel_slash,
                            read_buf.len() as u32,
                            roid,
                        );
                        if let Some(pool) = pool_ref {
                            if pool.get_unit(&git_pk, df.lang, &df.rel_slash, &mut unit) {
                                batch.pool_hits += 1;
                                batch.append_unit(
                                    fid as u32,
                                    wid as u16,
                                    &unit,
                                    None,
                                    None,
                                    false,
                                    true,
                                    super::content_racy_tag(&read_buf),
                                );
                                continue;
                            } else if pool.contains(&git_pk) {
                                corrupt_pool_hit = true;
                                batch.had_corrupt_pool_hit = true;
                            }
                        }
                    }
                    let meta_override = (!unchanged_since_walk && !torn).then_some(post_meta);
                    let is_git_clean = clean_oid.is_some();
                    let eff_meta = meta_override.unwrap_or(df.meta);
                    let buf_racy_tag = if torn {
                        crate::git::RACY_TAG_UNVERIFIED
                    } else if eff_meta.mtime_sec >= min_wall_sec.saturating_sub(2) {
                        super::content_racy_tag(&read_buf)
                    } else {
                        crate::git::RACY_TAG_STAT_ONLY
                    };

                    if read_buf.is_empty() {
                        unit.is_test_file = is_test_path(&df.rel_slash);
                        unit.total_lines = 0;
                        let new_pk = if save_to_pool && !torn {
                            let pk = if let Some(oid) = clean_oid {
                                PoolKey::new(KEY_GIT_OID, df.lang, &df.rel_slash, 0, oid)
                            } else {
                                PoolKey::new(
                                    KEY_CONTENT_FP,
                                    df.lang,
                                    &df.rel_slash,
                                    0,
                                    content_fp20(&read_buf),
                                )
                            };
                            (corrupt_pool_hit || !pool_ref.is_some_and(|p| p.contains(&pk)))
                                .then_some(pk)
                        } else {
                            None
                        };
                        batch.append_unit(
                            fid as u32,
                            wid as u16,
                            &unit,
                            new_pk,
                            meta_override,
                            torn,
                            is_git_clean,
                            buf_racy_tag,
                        );
                        continue;
                    }
                    if is_likely_binary(&read_buf, scratch.tier) {
                        if torn {
                            unit.is_test_file = is_test_path(&df.rel_slash);
                            unit.total_lines = 0;
                            batch.append_unit(
                                fid as u32,
                                wid as u16,
                                &unit,
                                None,
                                None,
                                true,
                                false,
                                crate::git::RACY_TAG_UNVERIFIED,
                            );
                        } else {
                            batch.binary_racy_tags.push((fid as u32, buf_racy_tag));
                        }
                        continue;
                    }

                    let src_len_u32 = read_buf.len() as u32;
                    let fp_key = if clean_oid.is_none() && !torn && pool_ref.is_some() {
                        Some(PoolKey::new(
                            KEY_CONTENT_FP,
                            df.lang,
                            &df.rel_slash,
                            src_len_u32,
                            content_fp20(&read_buf),
                        ))
                    } else {
                        None
                    };
                    if let (Some(pool), Some(pk)) = (pool_ref, fp_key) {
                        if pool.get_unit(&pk, df.lang, &df.rel_slash, &mut unit) {
                            batch.pool_hits += 1;
                            batch.append_unit(
                                fid as u32,
                                wid as u16,
                                &unit,
                                None,
                                meta_override,
                                false,
                                false,
                                buf_racy_tag,
                            );
                            continue;
                        } else if pool.contains(&pk) {
                            corrupt_pool_hit = true;
                            batch.had_corrupt_pool_hit = true;
                        }
                    }

                    scan_source_prechecked(
                        &read_buf,
                        df.lang,
                        &df.rel_slash,
                        &mut scratch,
                        &mut unit,
                    );
                    let new_pk = if save_to_pool && !torn {
                        let pk = if let Some(oid) = clean_oid {
                            PoolKey::new(KEY_GIT_OID, df.lang, &df.rel_slash, src_len_u32, oid)
                        } else {
                            fp_key.unwrap_or_else(|| {
                                PoolKey::new(
                                    KEY_CONTENT_FP,
                                    df.lang,
                                    &df.rel_slash,
                                    src_len_u32,
                                    content_fp20(&read_buf),
                                )
                            })
                        };
                        (corrupt_pool_hit || !pool_ref.is_some_and(|p| p.contains(&pk)))
                            .then_some(pk)
                    } else {
                        None
                    };
                    batch.append_unit(
                        fid as u32,
                        wid as u16,
                        &unit,
                        new_pk,
                        meta_override,
                        torn,
                        is_git_clean,
                        buf_racy_tag,
                    );
                }
            }
            batch.memo = Vec::new();
            #[cfg(not(target_env = "musl"))]
            if num_files >= 2048 {
                batch.files.shrink_to_fit();
                batch.syms.shrink_to_fit();
                batch.refs.shrink_to_fit();
                batch.imports.shrink_to_fit();
                batch.arena.shrink_to_fit();
                batch.new_pool_items.shrink_to_fit();
            }
            batch
        };

        let helpers = n_threads.saturating_sub(1);
        let mut handles = Vec::with_capacity(helpers);
        for wid in 1..=helpers {
            if let Ok(h) = std::thread::Builder::new()
                .stack_size(384 * 1024)
                .spawn_scoped(scope, move || run_worker(wid))
            {
                handles.push(h);
            } else {
                break;
            }
        }
        let mut batches = Vec::with_capacity(handles.len() + 1);
        batches.push(run_worker(0));
        for (idx, h) in handles.into_iter().enumerate() {
            if let Ok(mut b) = h.join() {
                let actual_wid = batches.len() as u16;
                if actual_wid != (idx + 1) as u16 {
                    for &mut (_, ref mut sl) in &mut b.files {
                        sl.worker_id = actual_wid;
                    }
                }
                batches.push(b);
            }
        }
        batches
    });

    let has_git_index = clean_git_oids.is_some();
    drop(clean_git_oids);
    drop(root_h);
    if let Some(ep) = &existing_pool {
        ep.advise_dontneed();
    }
    drop(existing_pool);
    sys::release_unused_heap();

    let total_new_pool: usize = worker_batches.iter().map(|b| b.new_pool_items.len()).sum();
    let replace_corrupt_pool =
        bypass_pool_read || worker_batches.iter().any(|b| b.had_corrupt_pool_hit);
    if let (Some(pool_stem), Some(pool_path)) = (&cp.pool_stem, &cp.pool_path)
        && total_new_pool > 0
    {
        let _ = save_merged_pool_streaming(
            &cp.cache_dir,
            pool_stem,
            pool_path,
            auth_key,
            replace_corrupt_pool,
            total_new_pool,
            |emit| {
                for wb in &mut worker_batches {
                    let items = std::mem::take(&mut wb.new_pool_items);
                    for (slice_idx, pk) in items {
                        let (_, sl) = wb.files[slice_idx as usize];
                        emit(pk, &mut |enc_buf, local_arena| {
                            encode_batch_slice(
                                sl.line_count,
                                &wb.syms[sl.sym_off as usize..(sl.sym_off + sl.sym_len) as usize],
                                &wb.refs[sl.ref_off as usize..(sl.ref_off + sl.ref_len) as usize],
                                &wb.imports
                                    [sl.imp_off as usize..(sl.imp_off + sl.imp_len) as usize],
                                &wb.arena,
                                enc_buf,
                                local_arena,
                            );
                        });
                    }
                }
            },
        );
        sys::release_unused_heap();
    }

    let mut file_imps = vec![(0u16, 0u32, 0u32); num_files];
    let mut total_syms = 0usize;
    let mut total_refs = 0usize;
    let mut total_pool_hits = 0usize;
    let mut total_worker_arena_bytes = 0usize;
    for b in &worker_batches {
        total_syms += b.syms.len();
        total_refs += b.refs.len();
        total_pool_hits += b.pool_hits;
        total_worker_arena_bytes += b.arena.len();
        for &(fid, sl) in &b.files {
            file_imps[fid as usize] = (sl.worker_id, sl.imp_off, sl.imp_len);
        }
    }

    // Resolve cross-file module imports with zero per-import heap allocations, then free `resolver`
    let resolver = ModuleResolver::new(&files);
    let mut dep_edges: Vec<DiskDepEdge> = Vec::with_capacity(num_files * 2);
    let mut local_targets: Vec<u32> = Vec::with_capacity(32);
    let mut file_imp_ranges: Vec<(u32, u16)> = vec![(0, 0); num_files];
    let mut comb_buf = [0u8; 1540];

    for (fid, df) in files.iter().enumerate() {
        local_targets.clear();
        let (wid, imp_off, imp_len) = file_imps[fid];
        if imp_len > 0 {
            let wb = &worker_batches[wid as usize];
            let imps = &wb.imports[imp_off as usize..(imp_off + imp_len) as usize];
            for imp in imps {
                let spec = wb.str_at(imp.module_spec);
                if spec.len() > 1024 {
                    continue;
                }
                if let Some(tf) = resolver.resolve(&df.rel_slash, df.lang, spec)
                    && tf != fid as u32
                {
                    local_targets.push(tf);
                }
                if imp.imported_sym.len > 0 && (imp.imported_sym.len as usize) <= 512 {
                    let isym = wb.str_at(imp.imported_sym);
                    let sep = if df.lang == crate::model::Lang::Rust { "::" } else { "." };
                    let mid = if spec.is_empty() || spec.ends_with('.') || spec.ends_with("::") {
                        ""
                    } else {
                        sep
                    };
                    let tlen = spec.len() + mid.len() + isym.len();
                    if tlen <= 1024 {
                        comb_buf[..spec.len()].copy_from_slice(spec.as_bytes());
                        comb_buf[spec.len()..spec.len() + mid.len()]
                            .copy_from_slice(mid.as_bytes());
                        comb_buf[spec.len() + mid.len()..tlen].copy_from_slice(isym.as_bytes());
                        if let Ok(comb) = std::str::from_utf8(&comb_buf[..tlen])
                            && let Some(tf) = resolver.resolve(&df.rel_slash, df.lang, comb)
                            && tf != fid as u32
                        {
                            local_targets.push(tf);
                        }
                    }
                }
            }
        }
        local_targets.sort_unstable();
        local_targets.dedup();
        local_targets.truncate(u16::MAX as usize);
        let edge_start = dep_edges.len() as u32;
        for &to_file in &local_targets {
            dep_edges.push(DiskDepEdge { from_file: fid as u32, to_file });
        }
        file_imp_ranges[fid] = (edge_start, local_targets.len() as u16);
    }
    drop(local_targets);
    drop(file_imps);
    drop(resolver);
    for wb in &mut worker_batches {
        wb.imports = Vec::new();
    }

    let n_wb = worker_batches.len().max(1);
    let path_bytes_total: usize = files.iter().map(|f| f.rel_slash.len()).sum();
    let init_intern_bytes =
        path_bytes_total.saturating_add(total_worker_arena_bytes / n_wb).saturating_add(4096);
    let mut interner =
        ArenaInterner::with_capacity(init_intern_bytes, (total_syms / 2).min(32_768));
    let root_path_sp = interner.intern(&ws.root.to_string_lossy(), false);
    let mut disk_files: Vec<DiskFile> = Vec::with_capacity(num_files);
    let mut file_ctime_hashes: Vec<u32> = Vec::with_capacity(num_files);
    let mut file_racy_tags: Vec<u32> = vec![u32::MAX; num_files];
    for (fid, df) in files.iter().enumerate() {
        let path_sp = interner.intern(&df.rel_slash, false);
        let (imp_start, imp_cnt) = file_imp_ranges[fid];
        file_ctime_hashes.push(df.meta.ctime_hash());
        let init_flags = if has_git_index { FILE_FLAG_DIRTY } else { 0 };
        disk_files.push(DiskFile {
            path: path_sp,
            mtime_sec: df.meta.mtime_sec,
            mtime_nsec: df.meta.mtime_nsec,
            size: df.meta.size as u32,
            ino_lo: df.meta.ino as u32,
            sym_start: 0,
            sym_count: 0,
            ref_start: 0,
            ref_count: 0,
            imp_edge_start: imp_start,
            imp_edge_count: imp_cnt,
            lang: df.lang as u8,
            flags: init_flags,
            pagerank_milli: 1000,
            line_count: 0,
            _pad: 0,
        });
    }
    drop(file_imp_ranges);
    drop(files);

    // Pass A: Drain `wb.syms` first (releasing each worker's `syms` Vec immediately) so
    // `unique_sym_by_hash` is ready BEFORE we stream `DiskRef`s directly to disk!
    let mut disk_syms: Vec<DiskSym> = Vec::with_capacity(total_syms / n_wb);
    let mut sym_name_hashes: Vec<u64> = Vec::with_capacity(total_syms / n_wb);
    for wb in &mut worker_batches {
        let syms_vec = std::mem::take(&mut wb.syms);
        let wb_arena = &wb.arena[..];
        let str_in = |sp: Span32| -> &str {
            if sp.len == 0 {
                ""
            } else {
                std::str::from_utf8(&wb_arena[sp.off as usize..sp.off as usize + sp.len as usize])
                    .unwrap_or("")
            }
        };
        disk_syms.reserve(syms_vec.len());
        sym_name_hashes.reserve(syms_vec.len());
        for &mut (fid, ref mut sl) in &mut wb.files {
            let sym_start = disk_syms.len() as u32;
            let syms = &syms_vec[sl.sym_off as usize..(sl.sym_off + sl.sym_len) as usize];
            for s in syms {
                let s_name_str = str_in(s.name);
                let nh = non_zero_hash(fnv1a_64(s_name_str.as_bytes()));
                let base_rank_i32 = (s.kind.canonical_rank() as i32) * 10
                    + if (s.flags & SYM_FLAG_EXPORTED) != 0 { 25 } else { 0 }
                    - if (s.flags & SYM_FLAG_PROTOTYPE) != 0 { 30 } else { 0 }
                    - if (s.flags & SYM_FLAG_TEST) != 0 { 40 } else { 0 }
                    - if (s.flags & SYM_FLAG_MOCK) != 0 { 35 } else { 0 };
                let base_rank = base_rank_i32.clamp(1, 30_000) as u16;

                disk_syms.push(DiskSym {
                    name: interner.intern_with_hash(s_name_str, nh),
                    scope: interner.intern(str_in(s.scope), true),
                    sig: interner.intern(str_in(s.sig), true),
                    doc: interner.intern(str_in(s.doc), false),
                    route: interner.intern(str_in(s.route), true),
                    file_id: fid,
                    attr_start_line: s.attr_start_line,
                    decl_line: s.decl_line,
                    end_line: s.end_line,
                    rank_score: base_rank,
                    kind: s.kind as u8,
                    flags: s.flags,
                    _pad: 0,
                });
                sym_name_hashes.push(nh);
            }
            let sym_cnt = (disk_syms.len() as u32) - sym_start;
            disk_files[fid as usize].sym_start = sym_start;
            disk_files[fid as usize].sym_count = sym_cnt;
            // Store global `sym_start` in `sl.sym_off` for `r.enclosing_sym` relocation in Pass B
            sl.sym_off = sym_start;
        }
        drop(syms_vec);
    }

    let mut unique_sym_by_hash = if total_refs > 0 && !disk_syms.is_empty() {
        let mut map = U64U32Map::with_capacity(disk_syms.len().min(131_072));
        for (sid, s) in disk_syms.iter().enumerate() {
            if (s.flags & (SYM_FLAG_TEST | SYM_FLAG_PROTOTYPE)) == 0 {
                map.insert_unique_or_mark(sym_name_hashes[sid], sid as u32, u32::MAX);
            }
        }
        Some(map)
    } else {
        None
    };

    let (tmp_file, tmp_path) = sys::create_private_temp_file(&cp.cache_dir, &cp.index_stem)?;
    let mut staged_dirs_tmp: Option<std::path::PathBuf> = None;

    let mut stats_out = BuildStats::default();
    let write_res = (|| -> io::Result<()> {
        let mut pw = PagedIndexWriter::new(tmp_file, *auth_key, file_id_tag)?;

        // Pass B: Stream `DiskRef`s DIRECTLY into `PagedIndexWriter` (`sec_refs`) in 6-KiB chunks
        // as each `WorkerBatch` is consumed and dropped — eliminating the entire 19+ MiB `Vec<DiskRef>`!
        let refs_byte_off = pw.align_to(8)?;
        let mut streamed_refs: u64 = 0;
        let mut ref_chunk: Vec<DiskRef> = Vec::with_capacity(256);
        let mut ref_name_hashes: Vec<u64> = Vec::with_capacity(total_refs / n_wb);
        let mut pr_edges = dep_edges.clone();
        let mut sym_in_calls = vec![0u16; disk_syms.len()];

        let flush_ref_chunk =
            |pw: &mut PagedIndexWriter, chunk: &mut Vec<DiskRef>| -> io::Result<()> {
                if !chunk.is_empty() {
                    let raw = unsafe {
                        std::slice::from_raw_parts(
                            chunk.as_ptr() as *const u8,
                            chunk.len() * std::mem::size_of::<DiskRef>(),
                        )
                    };
                    pw.write_bytes(raw)?;
                    chunk.clear();
                }
                Ok(())
            };

        for wb in worker_batches {
            ref_name_hashes.reserve(wb.refs.len());
            for &(bfid, btag) in &wb.binary_racy_tags {
                file_racy_tags[bfid as usize] = btag;
            }
            let mut meta_cursor = 0usize;
            for (slice_idx, &(fid, sl)) in wb.files.iter().enumerate() {
                file_racy_tags[fid as usize] = sl.racy_tag;
                let sym_start = sl.sym_off;
                let ref_start = streamed_refs as u32;

                let refs = &wb.refs[sl.ref_off as usize..(sl.ref_off + sl.ref_len) as usize];
                for r in refs {
                    let r_name_str = wb.str_at(r.name);
                    let rh = non_zero_hash(fnv1a_64(r_name_str.as_bytes()));
                    if let Some(ref sym_map) = unique_sym_by_hash
                        && let Some(tsid) = sym_map.get(rh)
                        && tsid != u32::MAX
                    {
                        sym_in_calls[tsid as usize] = sym_in_calls[tsid as usize].saturating_add(1);
                        let tfid = disk_syms[tsid as usize].file_id;
                        if tfid != fid && r.kind != RefKind::ReExport {
                            pr_edges.push(DiskDepEdge { from_file: fid, to_file: tfid });
                        }
                    }
                    let global_enclosing = if r.enclosing_sym == u32::MAX {
                        u32::MAX
                    } else {
                        sym_start + r.enclosing_sym
                    };
                    ref_chunk.push(DiskRef::new(
                        interner.intern_with_hash(r_name_str, rh),
                        interner.intern(wb.str_at(r.qualifier), true),
                        fid,
                        global_enclosing,
                        r.line,
                        r.kind as u8,
                        r.flags,
                    ));
                    ref_name_hashes.push(rh);
                    streamed_refs += 1;
                    if ref_chunk.len() == 256 {
                        flush_ref_chunk(&mut pw, &mut ref_chunk)?;
                    }
                }

                let df = &mut disk_files[fid as usize];
                if (sl.flags & SLICE_FLAG_TORN) != 0 {
                    df.mtime_sec = -1;
                } else if (sl.flags & SLICE_FLAG_HAS_META) != 0 {
                    while meta_cursor < wb.meta_overrides.len()
                        && (wb.meta_overrides[meta_cursor].0 as usize) < slice_idx
                    {
                        meta_cursor += 1;
                    }
                    if meta_cursor < wb.meta_overrides.len()
                        && wb.meta_overrides[meta_cursor].0 as usize == slice_idx
                    {
                        let mo = wb.meta_overrides[meta_cursor].1;
                        df.mtime_sec = mo.mtime_sec;
                        df.mtime_nsec = mo.mtime_nsec;
                        df.size = mo.size as u32;
                        df.ino_lo = mo.ino as u32;
                        file_ctime_hashes[fid as usize] = mo.ctime_hash();
                    }
                }
                df.ref_start = ref_start;
                df.ref_count = (streamed_refs as u32) - ref_start;
                if (sl.flags & SLICE_FLAG_TEST) != 0 {
                    df.flags |= FILE_FLAG_TEST;
                }
                if (sl.flags & SLICE_FLAG_GIT_CLEAN) != 0 {
                    df.flags &= !FILE_FLAG_DIRTY;
                }
                if (sl.flags & SLICE_FLAG_HAS_META) != 0 {
                    df.flags |= FILE_FLAG_DIRTY;
                }
                df.line_count = sl.line_count;
            }
            drop(wb);
        }
        flush_ref_chunk(&mut pw, &mut ref_chunk)?;
        drop(ref_chunk);
        drop(unique_sym_by_hash.take());
        interner.clear_table();
        sys::release_unused_heap();

        let sec_refs = SectionLoc { byte_off: refs_byte_off, count: streamed_refs };

        pr_edges.sort_unstable_by(|a, b| {
            a.from_file.cmp(&b.from_file).then_with(|| a.to_file.cmp(&b.to_file))
        });
        pr_edges.dedup_by(|a, b| a.from_file == b.from_file && a.to_file == b.to_file);

        let pr_milli = compute_pagerank_milli(num_files, &pr_edges);
        drop(pr_edges);
        for (fid, &pr) in pr_milli.iter().enumerate() {
            disk_files[fid].pagerank_milli = pr;
        }
        drop(pr_milli);

        for (sid, s) in disk_syms.iter_mut().enumerate() {
            let fanin_bonus = (sym_in_calls[sid] as u16).min(500) * 2;
            let file_pr_bonus =
                (disk_files[s.file_id as usize].pagerank_milli / 250).min(400) as u16;
            s.rank_score = s.rank_score.saturating_add(fanin_bonus).saturating_add(file_pr_bonus);
        }
        drop(sym_in_calls);

        stats_out = BuildStats {
            files_indexed: disk_files.len(),
            pool_hits: total_pool_hits,
            syms_indexed: disk_syms.len(),
            refs_indexed: streamed_refs as usize,
        };

        // Write & drop `disk_syms` (10+ MiB on 50k files) BEFORE staging `.dirs` and hash tables!
        let sec_syms = pw.write_pod_slice(&disk_syms)?;
        drop(disk_syms);
        sys::release_unused_heap();

        let build_finish = sys::unix_now_ns();
        if build_finish.0 < build_start.0 {
            let lo_f = build_finish.0.saturating_sub(2);
            for (fid, tag) in file_racy_tags.iter_mut().enumerate() {
                if *tag == crate::git::RACY_TAG_STAT_ONLY && disk_files[fid].mtime_sec >= lo_f {
                    *tag = crate::git::RACY_TAG_UNVERIFIED;
                }
            }
        }
        staged_dirs_tmp = super::stage_watched_dirs_snapshot(
            &visited_dirs,
            &aux_files,
            &git_exclude_metas,
            build_start,
            build_finish,
            &disk_files,
            &file_ctime_hashes,
            &file_racy_tags,
            &interner.buf,
            &cp.dirs_path,
            auth_key,
            file_id_tag,
        );
        drop(visited_dirs);
        drop(aux_files);
        drop(file_ctime_hashes);
        drop(file_racy_tags);

        let sec_files = pw.write_pod_slice(&disk_files)?;
        drop(disk_files);
        let arena_off = pw.align_to(8)?;
        let arena_len = interner.buf.len() as u64;
        pw.write_bytes(&interner.buf)?;
        drop(interner);
        sys::release_unused_heap();

        let (sym_slots, sym_postings) = build_hash_postings(&sym_name_hashes);
        drop(sym_name_hashes);
        let sec_sym_slots = pw.write_pod_slice(&sym_slots)?;
        drop(sym_slots);
        let sec_sym_posts = pw.write_pod_slice(&sym_postings)?;
        drop(sym_postings);

        let (ref_slots, ref_postings) = build_hash_postings(&ref_name_hashes);
        drop(ref_name_hashes);
        let sec_ref_slots = pw.write_pod_slice(&ref_slots)?;
        drop(ref_slots);
        let sec_ref_posts = pw.write_pod_slice(&ref_postings)?;
        drop(ref_postings);

        let sec_deps = pw.write_pod_slice(&dep_edges)?;
        dep_edges.sort_unstable_by(|a, b| {
            a.to_file.cmp(&b.to_file).then_with(|| a.from_file.cmp(&b.from_file))
        });
        let sec_revs = pw.write_pod_slice(&dep_edges)?;
        drop(dep_edges);

        let trailer = IndexTrailer {
            magic: *INDEX_MAGIC,
            version: INDEX_VERSION,
            arch_tag: ARCH_TAG,
            file_id_tag,
            created_unix_sec: build_start_sec,
            root_path: root_path_sp,
            files: sec_files,
            syms: sec_syms,
            refs: sec_refs,
            sym_hash_slots: sec_sym_slots,
            sym_postings: sec_sym_posts,
            ref_hash_slots: sec_ref_slots,
            ref_postings: sec_ref_posts,
            dep_edges: sec_deps,
            rev_edges: sec_revs,
            arena: SectionLoc { byte_off: arena_off, count: arena_len },
            page_tags_off: 0,
            page_count: 0,
            tags_table_mac: 0,
            trailer_mac: 0,
        };
        let _ = pw.finish(trailer)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        if let Some(dt) = staged_dirs_tmp {
            let _ = std::fs::remove_file(&dt);
        }
        return Err(e);
    }
    if let Err(e) = sys::atomic_replace_file(&tmp_path, &cp.index_path) {
        let _ = std::fs::remove_file(&tmp_path);
        if let Some(dt) = staged_dirs_tmp {
            let _ = std::fs::remove_file(&dt);
        }
        return Err(e);
    }
    if let Some(dt) = staged_dirs_tmp
        && sys::atomic_replace_file(&dt, &cp.dirs_path).is_err()
    {
        let _ = std::fs::remove_file(&dt);
    }

    sys::release_unused_heap();
    Ok(stats_out)
}
