//! Parallel multi-core index builder with flat per-worker arenas (zero per-file heap fragmentation),
//! cross-worktree `ZMAPWTP3` pool reuse, non-overlapping memory lifetimes, PageRank scoring, and
//! streaming 4-KiB-paged `ZMAPIDX1` output.

use std::{
    collections::HashMap,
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
        resolve::{ModuleResolver, compute_pagerank_milli},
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

/// Compact 40-byte per-file slice descriptor (down from 128 bytes — saves ~4.4 MiB on 50k files).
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
    arena_off: u32,
    arena_len: u32,
}

#[derive(Default)]
struct WorkerBatch {
    files: Vec<(u32, BatchSlice)>,
    syms: Vec<ExtractedSym>,
    refs: Vec<ExtractedRef>,
    imports: Vec<ExtractedImport>,
    arena: Vec<u8>,
    new_pool_items: Vec<(u32, PoolKey)>,
    meta_overrides: Vec<(u32, sys::FileMeta)>,
    binary_racy_tags: Vec<(u32, u32)>,
    pool_hits: usize,
    had_corrupt_pool_hit: bool,
}

#[inline]
fn shift_span(sp: Span32, base: u32) -> Span32 {
    if sp.len == 0 { Span32::default() } else { Span32::new(sp.off + base, sp.len) }
}

impl WorkerBatch {
    fn with_file_estimate(est_files: usize) -> Self {
        let f = est_files.min(512);
        Self {
            files: Vec::with_capacity(f),
            syms: Vec::with_capacity(f * 4),
            refs: Vec::with_capacity(f * 6),
            imports: Vec::with_capacity(f),
            arena: Vec::with_capacity(f * 128),
            new_pool_items: Vec::new(),
            meta_overrides: Vec::new(),
            binary_racy_tags: Vec::new(),
            pool_hits: 0,
            had_corrupt_pool_hit: false,
        }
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
        let arena_off = self.arena.len() as u32;
        let arena_len = u.arena.len() as u32;
        self.arena.extend_from_slice(&u.arena);

        let sym_off = self.syms.len() as u32;
        self.syms.reserve(u.syms.len());
        for s in &u.syms {
            self.syms.push(ExtractedSym {
                name: shift_span(s.name, arena_off),
                scope: shift_span(s.scope, arena_off),
                sig: shift_span(s.sig, arena_off),
                doc: shift_span(s.doc, arena_off),
                route: shift_span(s.route, arena_off),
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
            self.refs.push(ExtractedRef {
                name: shift_span(r.name, arena_off),
                qualifier: shift_span(r.qualifier, arena_off),
                enclosing_sym: r.enclosing_sym,
                line: r.line,
                kind: r.kind,
                flags: r.flags,
            });
        }
        let imp_off = self.imports.len() as u32;
        self.imports.reserve(u.imports.len());
        for im in &u.imports {
            self.imports.push(ExtractedImport {
                module_spec: shift_span(im.module_spec, arena_off),
                imported_sym: shift_span(im.imported_sym, arena_off),
                local_alias: shift_span(im.local_alias, arena_off),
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
                arena_off,
                arena_len,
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

struct ArenaInterner {
    buf: Vec<u8>,
    short_map: HashMap<u64, Span32>,
}

impl ArenaInterner {
    fn with_capacity(bytes_cap: usize, sym_cap: usize) -> Self {
        Self { buf: Vec::with_capacity(bytes_cap), short_map: HashMap::with_capacity(sym_cap) }
    }

    #[inline]
    fn intern(&mut self, s: &str, dedup: bool) -> Span32 {
        let b = s.as_bytes();
        if b.is_empty() {
            return Span32::default();
        }
        let b = truncate_utf8_bytes(b, u16::MAX as usize);
        if dedup && b.len() <= 64 {
            let h = fnv1a_64(b);
            if let Some(&sp) = self.short_map.get(&h)
                && &self.buf[sp.off as usize..sp.off as usize + sp.len as usize] == b
            {
                return sp;
            }
            let sp = self.push_raw(b);
            self.short_map.insert(h, sp);
            return sp;
        }
        self.push_raw(b)
    }

    #[inline]
    fn push_raw(&mut self, b: &[u8]) -> Span32 {
        let clipped = truncate_utf8_bytes(b, u16::MAX as usize);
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
    sys::worker_threads().min(8).min(num_files.div_ceil(8)).max(1)
}

#[derive(Clone, Debug, Default)]
pub struct BuildStats {
    pub files_indexed: usize,
    pub pool_hits: usize,
    pub syms_indexed: usize,
    pub refs_indexed: usize,
}

fn build_hash_postings(hashes: &[u64]) -> (Vec<HashPostingSlot>, Vec<u32>) {
    if hashes.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut postings: Vec<u32> =
        (0..(hashes.len() as u32)).filter(|&id| hashes[id as usize] != 0).collect();
    if postings.is_empty() {
        return (Vec::new(), Vec::new());
    }
    postings.sort_unstable_by(|&a, &b| {
        hashes[a as usize].cmp(&hashes[b as usize]).then_with(|| a.cmp(&b))
    });

    let mut distinct = 0usize;
    let mut prev = 0u64;
    for &id in &postings {
        let h = hashes[id as usize];
        if h != prev {
            distinct += 1;
            prev = h;
        }
    }
    let table_cap = (distinct * 2).next_power_of_two().max(16);
    let mask = table_cap - 1;
    let mut slots = vec![HashPostingSlot::default(); table_cap];

    let mut i = 0usize;
    while i < postings.len() {
        let h = hashes[postings[i] as usize];
        let start = i as u32;
        while i < postings.len() && hashes[postings[i] as usize] == h {
            i += 1;
        }
        let cnt = (i as u32) - start;
        let mut slot_idx = (h as usize) & mask;
        while slots[slot_idx].key_hash != 0 {
            slot_idx = (slot_idx + 1) & mask;
        }
        slots[slot_idx] = HashPostingSlot { key_hash: h, start, count: cnt };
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
    // Sample high-res build start timestamp BEFORE walking so racy same-tick edits are caught
    let build_start = sys::unix_now_ns();
    let build_start_sec = build_start.0;
    let walked = walk_workspace_tree(ws)?;
    let files = walked.files;
    let visited_dirs = walked.dirs;
    let aux_files = walked.aux_files;
    let git_exclude_metas = walked.git_exclude_metas;

    let num_files = files.len();
    // Stream `.git/index` directly against sorted `files` into a compact 21-byte/file buffer
    // (100% exact path match + zero multi-megabyte `HashMap` allocation!).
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

            loop {
                let base = next_ref.fetch_add(16, Ordering::Relaxed);
                if base >= files_ref.len() {
                    break;
                }
                let end = (base + 16).min(files_ref.len());
                for (fid, df) in files_ref.iter().enumerate().take(end).skip(base) {
                    unit.clear();

                    // Fast path 1: Git `.git/index` stat-clean blob OID hit in `ZMAPWTP6` (ZERO file read!)
                    // Includes `df.meta.size as u32` in `PoolKey` so Git LFS pointer <-> smudged transitions
                    // with identical Git OIDs never collide or poison sibling worktrees!
                    let mut clean_oid: Option<[u8; 20]> = None;
                    let mut racy_candidate_oid: Option<[u8; 20]> = None;
                    let mut corrupt_pool_hit = false;
                    if let Some((oids, present)) = git_oids_ref {
                        match present[fid] {
                            crate::git::GIT_OID_CLEAN => {
                                let oid = oids[fid];
                                clean_oid = Some(oid);
                                let git_pk = PoolKey::new(
                                    KEY_GIT_OID,
                                    df.lang,
                                    &df.rel_slash,
                                    df.meta.size as u32,
                                    oid,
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
                                            super::git_oid_racy_tag(&oid),
                                        );
                                        continue;
                                    } else if pool.contains(&git_pk) {
                                        corrupt_pool_hit = true;
                                        batch.had_corrupt_pool_hit = true;
                                    }
                                }
                            }
                            crate::git::GIT_OID_RACY => {
                                racy_candidate_oid = Some(oids[fid]);
                            }
                            _ => {}
                        }
                    }

                    // Read file safely via `openat2`/`O_NOFOLLOW` + `pread` with pre/post `fstat`
                    let (pre_meta, post_meta) = match root_ref.read_rel_bounded_with_meta(
                        &df.rel_slash,
                        sys::MAX_SOURCE_FILE_BYTES,
                        &mut read_buf,
                    ) {
                        Ok(pair) => pair,
                        Err(e) => {
                            // Transient FD/IO failures (`EMFILE`/`ENFILE`/`EIO`) must mark `torn`
                            // (`mtime_sec = -1`) so they are retried instead of cached as 0 symbols!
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
                        // Exact Git racy-index resolution (`ce_modified_check_fs`): file matches
                        // `.git/index` SHA-1 byte-for-byte even inside the same coarse kernel jiffy!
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
                    // Only run `content_racy_tag` when `eff_meta.mtime_sec` could fall inside
                    // `is_racy_stamp` (`>= min(build_start_sec, now_sec) - 2`): historical files
                    // with `mtime_nsec == 0` (tarballs/Docker/Nix/FAT) skip hashing completely!
                    let eff_meta = meta_override.unwrap_or(df.meta);
                    let min_wall_sec = build_start_sec.min(sys::unix_now_secs() as i64);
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

                    // Fast path 2: Content fingerprint hit in `ZMAPWTP6` (handles dirty/untracked identical files)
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

                    // Full SIMD lex + structural parse (binary check already passed above!)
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
            #[cfg(not(target_env = "musl"))]
            if num_files >= 4096 {
                batch.syms.shrink_to_fit();
                batch.refs.shrink_to_fit();
                batch.arena.shrink_to_fit();
            }
            batch
        };

        let helpers = n_threads.saturating_sub(1);
        let mut handles = Vec::with_capacity(helpers);
        for wid in 1..=helpers {
            if let Ok(h) = std::thread::Builder::new()
                .stack_size(512 * 1024)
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

    // Free `clean_git_oids`, `root_h`, and `existing_pool` mmap before merging/building!
    let has_git_index = clean_git_oids.is_some();
    drop(clean_git_oids);
    drop(root_h);
    drop(existing_pool);

    // Stream any newly parsed slices into `ZMAPWTP6` (`delta` or compacted `base`) under
    // `wtpool.lock` BEFORE allocating `ModuleResolver`, `ArenaInterner`, `disk_syms`, or `disk_refs`!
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
            |emit| {
                for wb in &worker_batches {
                    for &(slice_idx, pk) in &wb.new_pool_items {
                        let (_, sl) = wb.files[slice_idx as usize];
                        emit(pk, &mut |enc_buf| {
                            encode_batch_slice(
                                sl.line_count,
                                &wb.syms[sl.sym_off as usize..(sl.sym_off + sl.sym_len) as usize],
                                &wb.refs[sl.ref_off as usize..(sl.ref_off + sl.ref_len) as usize],
                                &wb.imports
                                    [sl.imp_off as usize..(sl.imp_off + sl.imp_len) as usize],
                                sl.arena_off,
                                &wb.arena
                                    [sl.arena_off as usize..(sl.arena_off + sl.arena_len) as usize],
                                enc_buf,
                            );
                        });
                    }
                }
            },
        );
    }

    // Map each `file_id` to `(worker_id, imp_off, imp_len)` for module import resolution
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

    // Resolve cross-file module imports, then immediately free `resolver` and `file_imps`
    let resolver = ModuleResolver::new(&files);
    let mut dep_edges: Vec<DiskDepEdge> = Vec::with_capacity(num_files * 2);
    let mut local_targets: Vec<u32> = Vec::with_capacity(32);
    let mut file_imp_ranges: Vec<(u32, u16)> = vec![(0, 0); num_files];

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
                    let comb = if spec.is_empty() || spec.ends_with('.') || spec.ends_with("::") {
                        format!("{spec}{isym}")
                    } else {
                        format!("{spec}{sep}{isym}")
                    };
                    if comb.len() <= 1024
                        && let Some(tf) = resolver.resolve(&df.rel_slash, df.lang, &comb)
                        && tf != fid as u32
                    {
                        local_targets.push(tf);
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

    // Pre-pack all file paths contiguously at the very start of `arena`; grow `interner.buf` and
    // `disk_syms`/`disk_refs` incrementally as each `WorkerBatch` is drained and freed so worker
    // heaps and final tables never double-buffer at 100% simultaneously!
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

    let mut disk_syms: Vec<DiskSym> = Vec::with_capacity(total_syms / n_wb);
    let mut disk_refs: Vec<DiskRef> = Vec::with_capacity(total_refs / n_wb);
    let mut sym_name_hashes: Vec<u64> = Vec::with_capacity(total_syms / n_wb);
    let mut ref_name_hashes: Vec<u64> = Vec::with_capacity(total_refs / n_wb);

    // Drain `worker_batches` one worker at a time (`into_iter()`) so each worker's arena is freed
    // as `interner` and `disk_syms`/`disk_refs` grow (eliminating double-buffering)!
    for wb in worker_batches {
        disk_syms.reserve(wb.syms.len());
        sym_name_hashes.reserve(wb.syms.len());
        disk_refs.reserve(wb.refs.len());
        ref_name_hashes.reserve(wb.refs.len());
        for &(bfid, btag) in &wb.binary_racy_tags {
            file_racy_tags[bfid as usize] = btag;
        }
        let mut meta_cursor = 0usize;
        for (slice_idx, &(fid, sl)) in wb.files.iter().enumerate() {
            file_racy_tags[fid as usize] = sl.racy_tag;
            let sym_start = disk_syms.len() as u32;
            let ref_start = disk_refs.len() as u32;

            let syms = &wb.syms[sl.sym_off as usize..(sl.sym_off + sl.sym_len) as usize];
            for s in syms {
                let s_name_str = wb.str_at(s.name);
                let nh = non_zero_hash(fnv1a_64(s_name_str.as_bytes()));
                let base_rank_i32 = (s.kind.canonical_rank() as i32) * 10
                    + if (s.flags & SYM_FLAG_EXPORTED) != 0 { 25 } else { 0 }
                    - if (s.flags & SYM_FLAG_PROTOTYPE) != 0 { 30 } else { 0 }
                    - if (s.flags & SYM_FLAG_TEST) != 0 { 40 } else { 0 }
                    - if (s.flags & SYM_FLAG_MOCK) != 0 { 35 } else { 0 };
                let base_rank = base_rank_i32.clamp(1, 30_000) as u16;

                disk_syms.push(DiskSym {
                    name: interner.intern(s_name_str, true),
                    scope: interner.intern(wb.str_at(s.scope), true),
                    sig: interner.intern(wb.str_at(s.sig), true),
                    doc: interner.intern(wb.str_at(s.doc), false),
                    route: interner.intern(wb.str_at(s.route), true),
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

            let refs = &wb.refs[sl.ref_off as usize..(sl.ref_off + sl.ref_len) as usize];
            for r in refs {
                let r_name_str = wb.str_at(r.name);
                let rh = non_zero_hash(fnv1a_64(r_name_str.as_bytes()));
                let global_enclosing = if r.enclosing_sym == u32::MAX {
                    u32::MAX
                } else {
                    sym_start + r.enclosing_sym
                };
                disk_refs.push(DiskRef::new(
                    interner.intern(r_name_str, true),
                    interner.intern(wb.str_at(r.qualifier), true),
                    fid,
                    global_enclosing,
                    r.line,
                    r.kind as u8,
                    r.flags,
                ));
                ref_name_hashes.push(rh);
            }

            let df = &mut disk_files[fid as usize];
            if (sl.flags & SLICE_FLAG_TORN) != 0 {
                // Force immediate freshness miss on next query if the file was mutated mid-`pread`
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
            df.sym_start = sym_start;
            df.sym_count = (disk_syms.len() as u32) - sym_start;
            df.ref_start = ref_start;
            df.ref_count = (disk_refs.len() as u32) - ref_start;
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
    // Free interner hash table and release worker heaps back to OS before PageRank / hash tables
    interner.short_map = HashMap::new();
    sys::release_unused_heap();

    // Count incoming caller fan-in + add unambiguous cross-file symbol edges for PageRank
    // (built AFTER freeing `worker_batches` + `interner.short_map` so peak RAM never stacks!)
    let mut pr_edges = dep_edges.clone();
    let mut sym_in_calls = vec![0u16; disk_syms.len()];
    if !disk_refs.is_empty() {
        let mut unique_sym_by_hash: HashMap<u64, u32> =
            HashMap::with_capacity(disk_syms.len().min(131_072));
        for (sid, s) in disk_syms.iter().enumerate() {
            if (s.flags & (SYM_FLAG_TEST | SYM_FLAG_PROTOTYPE)) == 0 {
                let nh = sym_name_hashes[sid];
                unique_sym_by_hash
                    .entry(nh)
                    .and_modify(|prev| *prev = u32::MAX)
                    .or_insert(sid as u32);
            }
        }
        for (rid, r) in disk_refs.iter().enumerate() {
            let rh = ref_name_hashes[rid];
            if let Some(&tsid) = unique_sym_by_hash.get(&rh)
                && tsid != u32::MAX
            {
                sym_in_calls[tsid as usize] = sym_in_calls[tsid as usize].saturating_add(1);
                let tfid = disk_syms[tsid as usize].file_id;
                if tfid != r.file_id && r.ref_kind() != RefKind::ReExport {
                    pr_edges.push(DiskDepEdge { from_file: r.file_id, to_file: tfid });
                }
            }
        }
    }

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
        let file_pr_bonus = (disk_files[s.file_id as usize].pagerank_milli / 250).min(400) as u16;
        s.rank_score = s.rank_score.saturating_add(fanin_bonus).saturating_add(file_pr_bonus);
    }
    drop(sym_in_calls);

    let stats = BuildStats {
        files_indexed: disk_files.len(),
        pool_hits: total_pool_hits,
        syms_indexed: disk_syms.len(),
        refs_indexed: disk_refs.len(),
    };

    // Stage `.dirs` freshness snapshot (`ZMAPDIR8`) to a temp file BEFORE freeing `disk_files` &
    // `interner.buf`, then atomically publish `.zmi` FIRST and `.dirs` SECOND so lock-free readers
    // never observe a new `.dirs` paired with an older `.zmi`.
    let build_finish = sys::unix_now_ns();
    // Guard against backward NTP wall-clock step mid-build (`build_finish.0 < build_start.0`):
    // any `RACY_TAG_STAT_ONLY` file whose `mtime_sec >= build_finish.0 - 2` fails closed!
    if build_finish.0 < build_start.0 {
        let lo_f = build_finish.0.saturating_sub(2);
        for (fid, tag) in file_racy_tags.iter_mut().enumerate() {
            if *tag == crate::git::RACY_TAG_STAT_ONLY && disk_files[fid].mtime_sec >= lo_f {
                *tag = crate::git::RACY_TAG_UNVERIFIED;
            }
        }
    }
    let staged_dirs_tmp = super::stage_watched_dirs_snapshot(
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

    // Stream `disk_files`, `disk_syms`, `disk_refs`, and `interner.buf` out to `ZMAPIDX1` FIRST
    // and return their RAM to the OS BEFORE constructing `sym_slots`/`ref_slots` hash tables!
    let (tmp_file, tmp_path) = match sys::create_private_temp_file(&cp.cache_dir, &cp.index_stem) {
        Ok(pair) => pair,
        Err(e) => {
            if let Some(dt) = staged_dirs_tmp {
                let _ = std::fs::remove_file(&dt);
            }
            return Err(e);
        }
    };
    let write_res = (|| -> io::Result<()> {
        let mut pw = PagedIndexWriter::new(tmp_file, *auth_key, file_id_tag)?;
        let sec_files = pw.write_pod_slice(&disk_files)?;
        drop(disk_files);
        let sec_syms = pw.write_pod_slice(&disk_syms)?;
        drop(disk_syms);
        let sec_refs = pw.write_pod_slice(&disk_refs)?;
        drop(disk_refs);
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
        // Sort `dep_edges` in place for `sec_revs` instead of cloning `rev_edges` (`-8B * E` peak RAM)!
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

    Ok(stats)
}
