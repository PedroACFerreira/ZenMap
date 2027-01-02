//! Workspace index lifecycle: cache keys, singleflight `flock` build coordination, parallel
//! parent-FD-cached 1-hop freshness verification (files + watched directories), corrupt-MAC
//! fail-closed recovery, and lazy TTL/LRU cache pruning (`14d` normal, `1d` scratch, `512 MiB` cap).

pub mod build;
pub mod format;
pub mod pool;
pub mod resolve;

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use memmap2::Mmap;

use crate::{
    auth::{
        AuthKey, fast_racy_hash31, fnv1a_128, hex128, keyed_fast_hash64, load_or_create_auth_key,
        random_build_tag, siphash24_keyed,
    },
    git::WorkspaceInfo,
    index::{
        build::{BuildStats, build_workspace_index},
        format::{DiskFile, IndexCorruptError, MappedIndex},
    },
    sys::{self, FileMeta, is_umbrella_dir, stat_nofollow},
};

pub const MAX_CACHE_TOTAL_BYTES: u64 = 512 << 20; // 512 MiB
pub const MAX_SCRATCH_CACHE_BYTES: u64 = 256 << 20; // 256 MiB cap so concurrent large linked worktrees never ping-pong evict
pub const ACTIVE_SCRATCH_GRACE_SECS: u64 = 300; // 5-minute active worktree grace before scratch-cap eviction
pub const NORMAL_TTL_SECS: u64 = 14 * 86_400; // 14 days
pub const SCRATCH_TTL_SECS: u64 = 2 * 3_600; // 2 hours

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RebuildCause {
    Initial,
    Changed,
    Forced,
}

pub struct OpenIndexResult {
    pub ws: WorkspaceInfo,
    pub index: MappedIndex,
    pub index_path: PathBuf,
    pub cache_dir: PathBuf,
    pub rebuilt: bool,
    pub rebuild_cause: Option<RebuildCause>,
    pub build_stats: Option<BuildStats>,
}

impl OpenIndexResult {
    #[inline]
    fn warm(ws: WorkspaceInfo, index: MappedIndex, cp: CachePaths) -> Self {
        Self {
            ws,
            index,
            index_path: cp.index_path,
            cache_dir: cp.cache_dir,
            rebuilt: false,
            rebuild_cause: None,
            build_stats: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CachePaths {
    pub cache_dir: PathBuf,
    pub index_stem: String,
    pub index_path: PathBuf,
    pub dirs_path: PathBuf,
    pub lock_path: PathBuf,
    pub pool_stem: Option<String>,
    pub pool_path: Option<PathBuf>,
}

#[inline]
fn path_hash128(p: &Path) -> u128 {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        fnv1a_128(p.as_os_str().as_bytes())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let mut raw = Vec::with_capacity(p.as_os_str().len() * 2);
        for u in p.as_os_str().encode_wide() {
            raw.extend_from_slice(&u.to_le_bytes());
        }
        fnv1a_128(&raw)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fnv1a_128(p.to_string_lossy().as_bytes())
    }
}

pub fn cache_paths_for_in(
    ws: &WorkspaceInfo,
    cache_override: Option<&Path>,
) -> io::Result<CachePaths> {
    let cache_dir = sys::cache_root_or(cache_override)?;
    let ws_hash = hex128(path_hash128(&ws.root));
    let prefix = if is_scratch_like_path(&ws.root) { "ws_tmp_" } else { "ws_" };
    let index_stem = format!("{prefix}{}", &ws_hash[..24]);
    let index_path = cache_dir.join(format!("{index_stem}.zmi"));
    let dirs_path = cache_dir.join(format!("{index_stem}.dirs"));
    let lock_path = cache_dir.join(format!("{index_stem}.lock"));

    let (pool_stem, pool_path) = if let Some(common) = &ws.common_git_dir {
        let ch = hex128(path_hash128(common));
        let pfx = if is_scratch_like_path(common) { "wtpool_tmp_" } else { "wtpool_" };
        let stem = format!("{pfx}{}", &ch[..24]);
        let path = cache_dir.join(format!("{stem}.zmp"));
        (Some(stem), Some(path))
    } else {
        let pfx = if is_scratch_like_path(&ws.root) { "wtpool_tmp_" } else { "wtpool_" };
        let stem = format!("{pfx}{}", &ws_hash[..24]);
        let path = cache_dir.join(format!("{stem}.zmp"));
        (Some(stem), Some(path))
    };

    Ok(CachePaths { cache_dir, index_stem, index_path, dirs_path, lock_path, pool_stem, pool_path })
}

fn is_scratch_like_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let lc = s.to_ascii_lowercase();
    lc.contains("/scratch/")
        || lc.contains("\\scratch\\")
        || lc.contains("/zmap-test-")
        || lc.contains("\\zmap-test-")
        || lc.starts_with("/tmp/")
        || lc.starts_with("/private/tmp/")
        || lc.starts_with("/var/tmp/")
        || lc.starts_with("/private/var/tmp/")
        || lc.starts_with("/var/folders/")
        || lc.starts_with("/private/var/folders/")
        || lc.contains("\\temp\\")
        || lc.contains("/.worktrees/")
        || lc.contains("\\.worktrees\\")
        || lc.contains("/worktrees/")
        || lc.contains("\\worktrees\\")
        || lc.contains("/.cursor/")
        || lc.contains("\\.cursor\\")
        || lc.contains("/.claude/")
        || lc.contains("\\.claude\\")
        || lc.contains("/.codex/")
        || lc.contains("\\.codex\\")
        || lc.contains("/agent-tools/")
}

const DIRS_MAGIC: &[u8; 8] = b"ZMAPDIR9";
// Domain tag bumped to `0B` for watched-entry-filtered `ZMAPDIR9` directory stamps.
const DIRS_BODY_DOMAIN: u64 = 0x5A4D_4449_5253_303B;
const DIRS_HDR_BYTES: usize = 88;
const STAMP_REC_BYTES: usize = 40;

#[inline]
pub(crate) fn git_oid_racy_tag(oid: &[u8; 20]) -> u32 {
    let v = sys::le_u32(oid, 0) | 0x8000_0000;
    if v >= crate::git::RACY_TAG_STAT_ONLY { v & 0xFFFF_FFF0 } else { v }
}

fn current_git_exclude_metas(ws: &WorkspaceInfo) -> [Option<(PathBuf, FileMeta)>; 2] {
    crate::git::git_exclude_paths(ws).map(|opt| {
        let excl = opt?;
        let m = stat_nofollow(&excl).ok()?;
        m.is_reg.then_some((excl, m))
    })
}

fn encode_exclude_digest(metas: &[Option<FileMeta>; 2], auth_key: &AuthKey) -> (u8, u64) {
    let mut mask = 0u8;
    let mut buf = [0u8; 64];
    for (slot, om) in metas.iter().enumerate() {
        if let Some(m) = om {
            mask |= 1u8 << slot;
            let base = slot * 32;
            buf[base..base + 8].copy_from_slice(&m.mtime_sec.to_le_bytes());
            buf[base + 8..base + 12].copy_from_slice(&m.mtime_nsec.to_le_bytes());
            buf[base + 12..base + 16].copy_from_slice(&m.ctime_hash().to_le_bytes());
            buf[base + 16..base + 24].copy_from_slice(&m.size.to_le_bytes());
            buf[base + 24..base + 32].copy_from_slice(&m.ino.to_le_bytes());
        }
    }
    (mask, siphash24_keyed(auth_key, &buf))
}

#[inline]
fn push_stamp_rec(
    payload: &mut Vec<u8>,
    mtime: (i64, u32),
    size: u32,
    ino_lo: u32,
    ch: u32,
    rtag: u32,
    loc: (u32, u32, u16),
) {
    payload.extend_from_slice(&mtime.0.to_le_bytes());
    payload.extend_from_slice(&mtime.1.to_le_bytes());
    payload.extend_from_slice(&size.to_le_bytes());
    payload.extend_from_slice(&ino_lo.to_le_bytes());
    payload.extend_from_slice(&ch.to_le_bytes());
    payload.extend_from_slice(&rtag.to_le_bytes());
    payload.extend_from_slice(&loc.0.to_le_bytes());
    payload.extend_from_slice(&loc.1.to_le_bytes());
    payload.extend_from_slice(&loc.2.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
}

/// Stages a zero-copy `Mmap`-able flat freshness table (`ZMAPDIR8`) bound to `file_id_tag` with
/// NUL-terminated path strings (enabling zero-copy 1-hop `fstatat(dir_fd, leaf_cptr)` on warm queries)
/// and full-payload keyed NH-SipHash MAC authentication (`DIRS_BODY_DOMAIN`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_watched_dirs_snapshot(
    rel_dirs: &[(String, FileMeta, u32)],
    aux_files: &[(String, FileMeta, u32)],
    git_exclude_metas: &[Option<(FileMeta, u32)>; 2],
    build_start: (i64, u32),
    build_finish: (i64, u32),
    disk_files: &[DiskFile],
    file_ctime_hashes: &[u32],
    file_racy_tags: &[u32],
    interner_buf: &[u8],
    dirs_path: &Path,
    auth_key: &AuthKey,
    file_id_tag: u64,
) -> Option<PathBuf> {
    let total_est = rel_dirs.len() + disk_files.len() + aux_files.len();
    let recs_bytes = total_est * STAMP_REC_BYTES;
    let mut payload: Vec<u8> = Vec::with_capacity(recs_bytes + rel_dirs.len() * 28 + 16_384);
    let mut str_arena: Vec<u8> = Vec::with_capacity(rel_dirs.len() * 28 + 8_192);
    // 2,048-slot direct-mapped memo `(tag, off, len)` deduplicating leaf basenames (`file_0.rs\0`, `mod.rs\0`)
    let mut leaf_memo: Box<[(u32, u32, u16); 2048]> = Box::new([(0u32, 0u32, 0u16); 2048]);
    let (mut dir_cnt, mut file_cnt, mut aux_cnt) = (0u32, 0u32, 0u32);

    let mut intern_leaf = |leaf: &[u8], str_arena: &mut Vec<u8>| -> Option<(u32, u16)> {
        let len_u16 = u16::try_from(leaf.len()).ok()?;
        if leaf.len() <= 96 {
            let h = crate::auth::fnv1a_64(leaf);
            let tag = (((h >> 32) as u32) ^ (h as u32)) | 1;
            let slot = (h as usize) & 2047;
            let (m_tag, m_off, m_len) = leaf_memo[slot];
            if m_tag == tag
                && m_len == len_u16
                && &str_arena[m_off as usize..m_off as usize + leaf.len()] == leaf
            {
                return Some((m_off, m_len));
            }
            let off = u32::try_from(str_arena.len()).ok()?;
            str_arena.extend_from_slice(leaf);
            str_arena.push(0);
            leaf_memo[slot] = (tag, off, len_u16);
            return Some((off, len_u16));
        }
        let off = u32::try_from(str_arena.len()).ok()?;
        str_arena.extend_from_slice(leaf);
        str_arena.push(0);
        Some((off, len_u16))
    };

    for (d, dm, dtag) in rel_dirs {
        if d.len() > u16::MAX as usize || (!d.is_empty() && sys::is_invalid_rel_path(d)) {
            return None;
        }
        let off = u32::try_from(str_arena.len()).ok()?;
        str_arena.extend_from_slice(d.as_bytes());
        str_arena.push(0);
        push_stamp_rec(
            &mut payload,
            (dm.mtime_sec, dm.mtime_nsec),
            u32::MAX,
            dm.ino as u32,
            dm.ctime_hash(),
            *dtag,
            (u32::MAX, off, d.len() as u16),
        );
        dir_cnt += 1;
    }

    let mut resolve_parent_and_leaf = |rel_str: &str| -> Option<(u32, u32, u16)> {
        let (parent_str, leaf_str) = rel_str.rsplit_once('/').unwrap_or(("", rel_str));
        if !leaf_str.is_empty()
            && leaf_str != "."
            && leaf_str != ".."
            && let Ok(did) = rel_dirs.binary_search_by(|(d, _, _)| d.as_str().cmp(parent_str))
            && (did as u32) < dir_cnt
        {
            let (off, l_u16) = intern_leaf(leaf_str.as_bytes(), &mut str_arena)?;
            return Some((did as u32, off, l_u16));
        }
        let off = u32::try_from(str_arena.len()).ok()?;
        str_arena.extend_from_slice(rel_str.as_bytes());
        str_arena.push(0);
        Some((u32::MAX, off, rel_str.len() as u16))
    };

    for (fid, df) in disk_files.iter().enumerate() {
        let s = df.path.off as usize;
        let rel = &interner_buf[s..s + df.path.len as usize];
        let Ok(rel_str) = std::str::from_utf8(rel) else { return None };
        if rel.is_empty() || rel.len() > u16::MAX as usize || sys::is_invalid_rel_path(rel_str) {
            return None;
        }
        let loc = resolve_parent_and_leaf(rel_str)?;
        let ch = file_ctime_hashes.get(fid).copied().unwrap_or(0);
        let rtag = file_racy_tags.get(fid).copied().unwrap_or(u32::MAX);
        push_stamp_rec(
            &mut payload,
            (df.mtime_sec, df.mtime_nsec),
            df.size,
            df.ino_lo,
            ch,
            rtag,
            loc,
        );
        file_cnt += 1;
    }

    for (af, am, atag) in aux_files {
        if af.is_empty() || af.len() > u16::MAX as usize || sys::is_invalid_rel_path(af) {
            return None;
        }
        let loc = resolve_parent_and_leaf(af)?;
        let clamped_sz = am.size.min((u32::MAX - 1) as u64) as u32;
        push_stamp_rec(
            &mut payload,
            (am.mtime_sec, am.mtime_nsec),
            clamped_sz,
            am.ino as u32,
            am.ctime_hash(),
            *atag,
            loc,
        );
        aux_cnt += 1;
    }
    drop(resolve_parent_and_leaf);
    drop(intern_leaf);
    drop(leaf_memo);

    payload.extend_from_slice(&str_arena);
    drop(str_arena);

    let plain_excl_metas =
        [git_exclude_metas[0].map(|(m, _)| m), git_exclude_metas[1].map(|(m, _)| m)];
    let (excl_mask, excl_digest) = encode_exclude_digest(&plain_excl_metas, auth_key);
    let excl_tag0 = git_exclude_metas[0].map_or(u32::MAX, |(_, t)| t);
    let excl_tag1 = git_exclude_metas[1].map_or(u32::MAX, |(_, t)| t);

    let body_mac = keyed_fast_hash64(auth_key, DIRS_BODY_DOMAIN ^ file_id_tag, &payload);
    let mut hdr = [0u8; DIRS_HDR_BYTES];
    hdr[0..8].copy_from_slice(DIRS_MAGIC);
    hdr[8..12].copy_from_slice(&dir_cnt.to_le_bytes());
    hdr[12..16].copy_from_slice(&file_cnt.to_le_bytes());
    hdr[16..20].copy_from_slice(&aux_cnt.to_le_bytes());
    hdr[20] = excl_mask;
    hdr[24..32].copy_from_slice(&excl_digest.to_le_bytes());
    hdr[32..40].copy_from_slice(&build_start.0.to_le_bytes());
    hdr[40..44].copy_from_slice(&build_start.1.to_le_bytes());
    hdr[44..48].copy_from_slice(&build_finish.1.to_le_bytes());
    hdr[48..56].copy_from_slice(&build_finish.0.to_le_bytes());
    hdr[56..60].copy_from_slice(&excl_tag0.to_le_bytes());
    hdr[60..64].copy_from_slice(&excl_tag1.to_le_bytes());
    hdr[64..72].copy_from_slice(&file_id_tag.to_le_bytes());
    hdr[72..80].copy_from_slice(&body_mac.to_le_bytes());
    let hdr_mac = siphash24_keyed(auth_key, &hdr[0..80]);
    hdr[80..88].copy_from_slice(&hdr_mac.to_le_bytes());

    let parent = dirs_path.parent()?;
    let (f, tmp) = sys::create_private_temp_file(parent, "dirs").ok()?;
    use std::io::{BufWriter, Write};
    let mut bw = BufWriter::with_capacity(64 * 1024, f);
    if bw.write_all(&hdr).is_ok() && bw.write_all(&payload).is_ok() && bw.flush().is_ok() {
        Some(tmp)
    } else {
        drop(bw);
        let _ = fs::remove_file(&tmp);
        None
    }
}

/// Returns `true` if `(exp_sec, exp_ns)` falls within the coarse-timer racy window around
/// `[build_start .. build_finish]` (`±50 ms` for sub-second filesystems covering Linux `< 6.13`
/// `CONFIG_HZ=100`/`250`, BSD, macOS, and Windows, or `±2 s` when `exp_ns == 0` on 1s/2s FSes).
#[inline]
fn is_racy_stamp(
    exp_sec: i64,
    exp_ns: u32,
    start_sec: i64,
    start_ns: u32,
    finish_sec: i64,
    finish_ns: u32,
) -> bool {
    let lo_sec = start_sec.min(finish_sec);
    let hi_sec = finish_sec.max(start_sec);
    if exp_ns == 0 {
        return exp_sec >= lo_sec.saturating_sub(2) && exp_sec <= hi_sec.saturating_add(2);
    }
    const MARGIN_NS: i128 = 50_000_000; // 50 ms
    let exp_total = (exp_sec as i128) * 1_000_000_000 + (exp_ns.min(999_999_999) as i128);
    let t_start = (start_sec as i128) * 1_000_000_000 + (start_ns.min(999_999_999) as i128);
    let t_finish = (finish_sec as i128) * 1_000_000_000 + (finish_ns.min(999_999_999) as i128);
    let lo_total = t_start.min(t_finish) - MARGIN_NS;
    let hi_total = t_start.max(t_finish) + MARGIN_NS;
    exp_total >= lo_total && exp_total <= hi_total
}

fn verify_locked_identity(lf: &fs::File, lock_path: &Path) -> bool {
    if sys::try_lock_exclusive(lf).is_err() {
        return false;
    }
    #[cfg(windows)]
    {
        sys::windows_handle_matches_path(lf, lock_path)
    }
    #[cfg(not(windows))]
    {
        let (Ok(fd_m), Ok(path_m)) = (lf.metadata(), stat_nofollow(lock_path)) else {
            return false;
        };
        sys::same_file_identity(&fd_m, &path_m)
    }
}

/// Returns `true` if every watched directory, every indexed file, and every ignore file still
/// matches disk metadata (using per-worker cached parent directory FDs + zero-copy NUL-terminated
/// leaf `fstatat` so 50,000-file deep monorepos verify in ~1.5–2.5 ms).
pub fn is_index_fresh(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    dirs_path: &Path,
    auth_key: &AuthKey,
) -> Result<bool, IndexCorruptError> {
    let Ok((file, meta)) = sys::open_private_cache_readonly(dirs_path) else {
        return Ok(false);
    };
    if meta.size < DIRS_HDR_BYTES as u64 || meta.size > (128 << 20) {
        return Ok(false);
    }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else {
        return Ok(false);
    };
    if mmap.len() < DIRS_HDR_BYTES || &mmap[0..8] != DIRS_MAGIC {
        return Ok(false);
    }
    if (siphash24_keyed(auth_key, &mmap[0..80]) ^ sys::le_u64(&mmap, 80)) != 0 {
        return Ok(false);
    }
    let stamp_tag = sys::le_u64(&mmap, 64);
    if stamp_tag != idx.trailer.file_id_tag {
        return Ok(false);
    }
    let actual_body_mac =
        keyed_fast_hash64(auth_key, DIRS_BODY_DOMAIN ^ stamp_tag, &mmap[DIRS_HDR_BYTES..]);
    if (actual_body_mac ^ sys::le_u64(&mmap, 72)) != 0 {
        return Ok(false);
    }
    let dir_cnt = sys::le_u32(&mmap, 8) as usize;
    let file_cnt = sys::le_u32(&mmap, 12) as usize;
    let aux_cnt = sys::le_u32(&mmap, 16) as usize;
    if file_cnt != idx.trailer.files.count as usize {
        return Ok(false);
    }

    let start_sec = sys::le_i64(&mmap, 32);
    let start_ns = sys::le_u32(&mmap, 40);
    let finish_ns = sys::le_u32(&mmap, 44);
    let finish_sec = sys::le_i64(&mmap, 48);
    let exp_excl_tags = [sys::le_u32(&mmap, 56), sys::le_u32(&mmap, 60)];
    let cur_excl = current_git_exclude_metas(ws);
    let plain_cur_excl =
        [cur_excl[0].as_ref().map(|(_, m)| *m), cur_excl[1].as_ref().map(|(_, m)| *m)];
    let (cur_mask, cur_digest) = encode_exclude_digest(&plain_cur_excl, auth_key);
    if cur_mask != mmap[20] || (cur_digest ^ sys::le_u64(&mmap, 24)) != 0 {
        return Ok(false);
    }
    let mut had_racy_excl = false;
    let mut max_excl_sec = i64::MIN;
    for (slot, pair) in cur_excl.iter().enumerate() {
        if let Some((excl_path, em)) = pair {
            max_excl_sec = max_excl_sec.max(em.mtime_sec);
            if is_racy_stamp(
                em.mtime_sec,
                em.mtime_nsec,
                start_sec,
                start_ns,
                finish_sec,
                finish_ns,
            ) {
                had_racy_excl = true;
                let exp_tag = exp_excl_tags[slot];
                if exp_tag == u32::MAX {
                    return Ok(false);
                }
                match sys::read_source_bounded(excl_path, 1 << 20) {
                    Ok(raw) => {
                        if exp_tag == crate::git::RACY_TAG_UNREADABLE
                            || fast_racy_hash31(&raw) != exp_tag
                        {
                            return Ok(false);
                        }
                    }
                    Err(e) => {
                        let unreadable = matches!(
                            e.kind(),
                            io::ErrorKind::PermissionDenied
                                | io::ErrorKind::InvalidData
                                | io::ErrorKind::InvalidInput
                        );
                        if !unreadable || exp_tag != crate::git::RACY_TAG_UNREADABLE {
                            return Ok(false);
                        }
                    }
                }
            }
        }
    }

    let total = dir_cnt.saturating_add(file_cnt).saturating_add(aux_cnt);
    let Some(table_end) =
        total.checked_mul(STAMP_REC_BYTES).and_then(|b| b.checked_add(DIRS_HDR_BYTES))
    else {
        return Ok(false);
    };
    if table_end > mmap.len() {
        return Ok(false);
    }

    let recs = &mmap[DIRS_HDR_BYTES..table_end];
    let str_arena = &mmap[table_end..];
    let root_h = sys::RootDirHandle::open(&ws.root);
    let now_sec_snap = sys::unix_now_secs() as i64;
    let dir_drift_budget = AtomicUsize::new(0);
    let healed_dirs: std::sync::Mutex<Vec<(usize, i64, u32, u32)>> =
        std::sync::Mutex::new(Vec::new());

    let check_item = |i: usize,
                      dir_cache: &mut sys::ParentDirFdCache,
                      racy_buf: &mut Vec<u8>,
                      saw_racy: &mut bool,
                      max_sec: &mut i64|
     -> bool {
        let p = i * STAMP_REC_BYTES;
        let exp_sec = sys::le_i64(recs, p);
        let exp_ns = sys::le_u32(recs, p + 8);
        let f_sz = sys::le_u32(recs, p + 12) as u64;
        let f_ino = sys::le_u32(recs, p + 16);
        let exp_ch = sys::le_u32(recs, p + 20);
        let racy_tag = sys::le_u32(recs, p + 24);
        let parent_id = sys::le_u32(recs, p + 28);
        let off = sys::le_u32(recs, p + 32) as usize;
        let len = sys::le_u16(recs, p + 36) as usize;
        let Some(end_str) = off.checked_add(len) else { return false };
        if end_str >= str_arena.len() || str_arena[end_str] != 0 || (i >= dir_cnt && len == 0) {
            return false;
        }
        let nul_str = &str_arena[off..=end_str];
        let dir_nul_opt: Option<&[u8]> = if i >= dir_cnt && parent_id != u32::MAX {
            let did = parent_id as usize;
            if did >= dir_cnt {
                return false;
            }
            let dp = did * STAMP_REC_BYTES;
            let d_off = sys::le_u32(recs, dp + 32) as usize;
            let d_len = sys::le_u16(recs, dp + 36) as usize;
            let Some(d_end) = d_off.checked_add(d_len) else { return false };
            if d_end >= str_arena.len() || str_arena[d_end] != 0 {
                return false;
            }
            Some(&str_arena[d_off..=d_end])
        } else {
            None
        };
        let Ok(m) = (if let Some(dir_nul) = dir_nul_opt {
            dir_cache.stat_by_dir_id(&root_h, parent_id, dir_nul, nul_str)
        } else {
            dir_cache.stat_trusted_nul_rel(&root_h, nul_str)
        }) else {
            return false;
        };
        let ino_ok = f_ino == 0 || m.ino == 0 || (m.ino as u32) == f_ino;
        let meta_ok = if i < dir_cnt {
            m.is_dir
                && m.mtime_sec == exp_sec
                && m.mtime_nsec == exp_ns
                && ino_ok
                && m.ctime_hash() == exp_ch
        } else {
            let cmp_sz =
                if i >= dir_cnt + file_cnt { m.size.min((u32::MAX - 1) as u64) } else { m.size };
            m.is_reg
                && m.mtime_sec == exp_sec
                && m.mtime_nsec == exp_ns
                && cmp_sz == f_sz
                && ino_ok
                && m.ctime_hash() == exp_ch
        };
        if !meta_ok {
            if i < dir_cnt
                && m.is_dir
                && ino_ok
                && racy_tag < crate::git::RACY_TAG_STAT_ONLY
                && dir_drift_budget.fetch_add(1, Ordering::Relaxed) < 256
                && let Ok(rel_dir) = std::str::from_utf8(&str_arena[off..end_str])
                && crate::git::compute_dir_listing_tag(&root_h, &ws.root, rel_dir, &m).ok()
                    == Some(racy_tag)
            {
                *max_sec = (*max_sec).max(m.mtime_sec);
                if m.mtime_sec < now_sec_snap.saturating_sub(2)
                    && let Ok(mut hd) = healed_dirs.lock()
                    && hd.len() < 256
                {
                    hd.push((i, m.mtime_sec, m.mtime_nsec, m.ctime_hash()));
                }
                return true;
            }
            return false;
        }
        *max_sec = (*max_sec).max(exp_sec);
        if !is_racy_stamp(exp_sec, exp_ns, start_sec, start_ns, finish_sec, finish_ns) {
            return true;
        }
        *saw_racy = true;
        if racy_tag == crate::git::RACY_TAG_UNVERIFIED {
            return false;
        }
        if racy_tag == crate::git::RACY_TAG_STAT_ONLY {
            return true;
        }
        let Ok(str_part) = std::str::from_utf8(&str_arena[off..end_str]) else { return false };
        let joined_rel: String;
        let rel: &str = if let Some(dir_nul) = dir_nul_opt {
            let Ok(d_str) = std::str::from_utf8(&dir_nul[..dir_nul.len() - 1]) else {
                return false;
            };
            if d_str.is_empty() {
                str_part
            } else {
                joined_rel = format!("{d_str}/{str_part}");
                &joined_rel
            }
        } else {
            str_part
        };
        let item_max_bytes =
            if i >= dir_cnt + file_cnt { 1 << 20 } else { sys::MAX_SOURCE_FILE_BYTES };
        if i < dir_cnt {
            crate::git::compute_dir_listing_tag(&root_h, &ws.root, rel, &m).ok() == Some(racy_tag)
        } else if racy_tag == crate::git::RACY_TAG_UNREADABLE {
            matches!(
                dir_cache.read_rel_with_hint(&root_h, rel, None, item_max_bytes, racy_buf),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::PermissionDenied
                            | io::ErrorKind::InvalidData
                            | io::ErrorKind::InvalidInput
                    )
            )
        } else {
            let Ok((pre, post)) =
                dir_cache.read_rel_with_hint(&root_h, rel, Some(&m), item_max_bytes, racy_buf)
            else {
                return false;
            };
            let cmp_pre_sz = if i >= dir_cnt + file_cnt {
                pre.size.min((u32::MAX - 1) as u64)
            } else {
                pre.size
            };
            if !post.same_version_as(&pre)
                || pre.mtime_sec != exp_sec
                || pre.mtime_nsec != exp_ns
                || cmp_pre_sz != f_sz
            {
                return false;
            }
            if (racy_tag & 0x8000_0000) != 0 {
                if git_oid_racy_tag(&crate::auth::git_blob_sha1(racy_buf)) == racy_tag {
                    return true;
                }
                let Some(first_cr) = racy_buf.iter().position(|&b| b == b'\r') else {
                    return false;
                };
                let mut w = first_cr;
                for r in first_cr..racy_buf.len() {
                    let b = racy_buf[r];
                    if b == b'\r' && racy_buf.get(r + 1) == Some(&b'\n') {
                        continue;
                    }
                    racy_buf[w] = b;
                    w += 1;
                }
                if w == racy_buf.len() {
                    return false;
                }
                racy_buf.truncate(w);
                git_oid_racy_tag(&crate::auth::git_blob_sha1(racy_buf)) == racy_tag
            } else {
                fast_racy_hash31(racy_buf) == racy_tag
            }
        }
    };

    let (fresh, had_racy, max_sec) = if total <= 1024 {
        let mut dir_cache = sys::ParentDirFdCache::new();
        let mut racy_buf = Vec::new();
        let (mut saw_racy, mut max_s, mut ok) = (had_racy_excl, max_excl_sec, true);
        for i in 0..total {
            if !check_item(i, &mut dir_cache, &mut racy_buf, &mut saw_racy, &mut max_s) {
                ok = false;
                break;
            }
        }
        (ok, saw_racy, max_s)
    } else {
        use std::sync::atomic::AtomicI64;
        let helpers = sys::worker_threads().min(16).min(total.div_ceil(512)).saturating_sub(1);
        let next = AtomicUsize::new(0);
        let stale = AtomicBool::new(false);
        let any_racy = AtomicBool::new(had_racy_excl);
        let global_max = AtomicI64::new(max_excl_sec);

        let worker = || {
            let mut dir_cache = sys::ParentDirFdCache::new();
            let mut racy_buf = Vec::new();
            let (mut local_racy, mut local_max) = (false, i64::MIN);
            while !stale.load(Ordering::Relaxed) {
                let base = next.fetch_add(512, Ordering::Relaxed);
                if base >= total {
                    break;
                }
                for i in base..(base + 512).min(total) {
                    if !check_item(
                        i,
                        &mut dir_cache,
                        &mut racy_buf,
                        &mut local_racy,
                        &mut local_max,
                    ) {
                        stale.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            }
            if local_racy {
                any_racy.store(true, Ordering::Relaxed);
            }
            let _ = global_max.fetch_max(local_max, Ordering::Relaxed);
        };

        std::thread::scope(|s| {
            for _ in 0..helpers {
                let _ = std::thread::Builder::new().stack_size(512 * 1024).spawn_scoped(s, worker);
            }
            worker();
        });

        (
            !stale.load(Ordering::Relaxed),
            any_racy.load(Ordering::Relaxed),
            global_max.load(Ordering::Relaxed),
        )
    };

    let healed = healed_dirs.into_inner().unwrap_or_default();
    if fresh && (had_racy || !healed.is_empty()) {
        let now_sec = sys::unix_now_secs() as i64;
        let hi_win = finish_sec.max(start_sec);
        let can_age_racy =
            had_racy && now_sec > hi_win.saturating_add(2) && max_sec < now_sec.saturating_sub(2);
        if can_age_racy || !healed.is_empty() {
            let lock_path = dirs_path.with_extension("lock");
            if let Ok(lf) = open_existing_lock_nofollow(&lock_path)
                && verify_locked_identity(&lf, &lock_path)
                && stat_nofollow(dirs_path).is_ok_and(|cur_m| cur_m.same_version_as(&meta))
            {
                let mut updated = mmap.to_vec();
                drop(mmap);
                if !healed.is_empty() {
                    for &(dir_idx, m_sec, m_ns, m_ch) in &healed {
                        let rec_off = DIRS_HDR_BYTES + dir_idx * STAMP_REC_BYTES;
                        updated[rec_off..rec_off + 8].copy_from_slice(&m_sec.to_le_bytes());
                        updated[rec_off + 8..rec_off + 12].copy_from_slice(&m_ns.to_le_bytes());
                        updated[rec_off + 20..rec_off + 24].copy_from_slice(&m_ch.to_le_bytes());
                    }
                    let body_mac = keyed_fast_hash64(
                        auth_key,
                        DIRS_BODY_DOMAIN ^ stamp_tag,
                        &updated[DIRS_HDR_BYTES..],
                    );
                    updated[72..80].copy_from_slice(&body_mac.to_le_bytes());
                }
                if can_age_racy {
                    updated[32..40].copy_from_slice(&now_sec.to_le_bytes());
                    updated[40..48].fill(0);
                    updated[48..56].copy_from_slice(&now_sec.to_le_bytes());
                }
                let hdr_mac = siphash24_keyed(auth_key, &updated[0..80]);
                updated[80..88].copy_from_slice(&hdr_mac.to_le_bytes());
                let _ = sys::atomic_write_private(dirs_path, "dirs_age", &updated, false);
                return Ok(true);
            }
        }
    }

    Ok(fresh)
}

fn load_auth_key_lazy_mkdir(cache_dir: &Path) -> io::Result<AuthKey> {
    match load_or_create_auth_key(cache_dir) {
        Ok(k) => Ok(k),
        Err(e) => {
            sys::create_private_dir_all(cache_dir)?;
            Err(e)
        }
    }
}

fn verify_or_retry_locked(
    ws: &WorkspaceInfo,
    cp: &CachePaths,
    auth_key: &AuthKey,
    lock: &mut Option<fs::File>,
    mut seen_tag: Option<u64>,
    reject_tag: Option<u64>,
) -> io::Result<Option<MappedIndex>> {
    for attempt in 0..3 {
        if let Ok(idx) = MappedIndex::open(&cp.index_path, auth_key)
            && Some(idx.trailer.file_id_tag) != reject_tag
        {
            if Some(idx.trailer.file_id_tag) == seen_tag {
                // Already checked this exact `file_id_tag` right before acquiring the lock and
                // proved it stale; do not repeat a redundant full-workspace `fstatat` scan!
                break;
            }
            if attempt < 2 {
                seen_tag = Some(idx.trailer.file_id_tag);
                *lock = None;
                if matches!(is_index_fresh(ws, &idx, &cp.dirs_path, auth_key), Ok(true)) {
                    return Ok(Some(idx));
                }
                *lock = Some(sys::acquire_exclusive_lock(&cp.lock_path)?);
                continue;
            } else if matches!(is_index_fresh(ws, &idx, &cp.dirs_path, auth_key), Ok(true)) {
                *lock = None;
                return Ok(Some(idx));
            }
        }
        break;
    }
    Ok(None)
}

/// Opens a fresh authenticated `MappedIndex` for `target_dir`, building or rebuilding under a
/// singleflight `flock` if missing, stale, or MAC-corrupted.
pub fn open_or_build_index(target_dir: &Path, force_rebuild: bool) -> io::Result<OpenIndexResult> {
    open_or_build_index_in(target_dir, force_rebuild, None)
}

pub fn open_or_build_index_in(
    target_dir: &Path,
    force_rebuild: bool,
    cache_override: Option<&Path>,
) -> io::Result<OpenIndexResult> {
    let ws = crate::git::discover_workspace(target_dir)?;
    if is_umbrella_dir(&ws.root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to index broad umbrella directory '{}' without a project root; cd into a project first",
                ws.root.display()
            ),
        ));
    }

    let cp = cache_paths_for_in(&ws, cache_override)?;
    let auth_key = load_auth_key_lazy_mkdir(&cp.cache_dir)?;
    let had_existing = cp.index_path.exists();

    let mut prev_tag: Option<u64> = None;
    if !force_rebuild && let Ok(idx) = MappedIndex::open(&cp.index_path, &auth_key) {
        prev_tag = Some(idx.trailer.file_id_tag);
        if matches!(is_index_fresh(&ws, &idx, &cp.dirs_path, &auth_key), Ok(true)) {
            return Ok(OpenIndexResult::warm(ws, idx, cp));
        }
    }

    sys::create_private_dir_all(&cp.cache_dir)?;
    // Acquire singleflight lock so 100–500 concurrent agents in the same worktree build ONCE!
    let mut lock = Some(sys::acquire_exclusive_lock(&cp.lock_path)?);

    if !force_rebuild
        && let Some(idx) = verify_or_retry_locked(&ws, &cp, &auth_key, &mut lock, prev_tag, None)?
    {
        return Ok(OpenIndexResult::warm(ws, idx, cp));
    }

    let cause = if force_rebuild {
        RebuildCause::Forced
    } else if !had_existing {
        RebuildCause::Initial
    } else {
        RebuildCause::Changed
    };
    let res = build_locked(&ws, &cp, &auth_key, force_rebuild, cause);
    drop(lock);
    res
}

/// Forces an immediate singleflight rebuild after a lazy 4-KiB page MAC failure mid-query (`fail-closed`).
pub fn rebuild_after_corruption(
    ws: &WorkspaceInfo,
    corrupt_file_id_tag: u64,
) -> io::Result<OpenIndexResult> {
    rebuild_after_corruption_in(ws, corrupt_file_id_tag, None)
}

pub fn rebuild_after_corruption_in(
    ws: &WorkspaceInfo,
    corrupt_file_id_tag: u64,
    cache_override: Option<&Path>,
) -> io::Result<OpenIndexResult> {
    let cp = cache_paths_for_in(ws, cache_override)?;
    let auth_key = load_auth_key_lazy_mkdir(&cp.cache_dir)?;
    sys::create_private_dir_all(&cp.cache_dir)?;
    let mut lock = Some(sys::acquire_exclusive_lock(&cp.lock_path)?);
    if let Some(idx) = verify_or_retry_locked(
        ws,
        &cp,
        &auth_key,
        &mut lock,
        Some(corrupt_file_id_tag),
        Some(corrupt_file_id_tag),
    )? {
        return Ok(OpenIndexResult::warm(ws.clone(), idx, cp));
    }
    let res = build_locked(ws, &cp, &auth_key, true, RebuildCause::Changed);
    drop(lock);
    res
}

fn build_locked(
    ws: &WorkspaceInfo,
    cp: &CachePaths,
    auth_key: &AuthKey,
    bypass_pool_read: bool,
    cause: RebuildCause,
) -> io::Result<OpenIndexResult> {
    let file_id_tag = random_build_tag(ws.root.to_string_lossy().as_bytes());
    let stats = build_workspace_index(ws, cp, bypass_pool_read, auth_key, file_id_tag)?;
    if cp.index_stem.contains("_tmp_") || (file_id_tag & 3) == 0 {
        let _ = prune_cache_dir_excluding(
            &cp.cache_dir,
            CachePruneMode::PruneExpired,
            Some(&cp.index_stem),
            cp.pool_stem.as_deref(),
        );
    }
    let idx = MappedIndex::open(&cp.index_path, auth_key).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "newly built ZMAPIDX1 failed MAC open")
    })?;

    Ok(OpenIndexResult {
        ws: ws.clone(),
        index: idx,
        index_path: cp.index_path.clone(),
        cache_dir: cp.cache_dir.clone(),
        rebuilt: true,
        rebuild_cause: Some(cause),
        build_stats: Some(stats),
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CachePruneMode {
    StatusOnly,
    PruneExpired,
    ClearAll,
}

#[derive(Clone, Debug, Default)]
pub struct CacheSummary {
    pub files: usize,
    pub total_bytes: u64,
    pub removed_files: usize,
    pub removed_bytes: u64,
}

/// Strict whitelist: `prune_cache_dir` ONLY inspects or unlinks ZenMap's own cache artifacts,
/// never touching unrelated user files even if `ZMAP_CACHE_DIR` points at a shared folder.
fn is_managed_zmap_cache_file(name: &str) -> bool {
    if matches!(
        name,
        "zmap.key"
            | "zmap.key.lock"
            | "gc.lock"
            | "stats.json"
            | "stats.lock"
            | "autoupdate.stamp"
            | "autoupdate.lock"
    ) {
        return false;
    }
    if name.starts_with("ws_") || name.starts_with("wtpool_") {
        return [".zmi", ".dirs", ".zmp", ".lock"].iter().any(|s| name.ends_with(s))
            || name.contains(".tmp.")
            || name.contains(".retire.");
    }
    const TMP_PREFIXES: &[&str] = &[
        "autoupdate.retire.",
        "autoupdate.stamp.tmp.",
        "dirs.tmp.",
        "dirs.zmap.tmp.",
        "dirs_age.",
        "stats.json.tmp.",
        "stats.zmap.tmp.",
        "stats.retire.",
        "telemetry.json.tmp.",
        "zmap.key.key.tmp.",
        "zmap.key.tmp.",
        "zmap.key.zmap.tmp.",
        "zmap.retire.",
        "update-tmp.",
    ];
    TMP_PREFIXES.iter().any(|pfx| name.starts_with(pfx))
}

fn open_existing_lock_nofollow(lock_path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lock_path)
    }
    #[cfg(not(unix))]
    {
        if !stat_nofollow(lock_path)?.is_reg {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "non-regular lock"));
        }
        fs::OpenOptions::new().read(true).write(true).open(lock_path)
    }
}

fn stem_has_live_siblings(cache_dir: &Path, stem: &str) -> bool {
    let exts = if stem.starts_with("ws_") { [".zmi", ".dirs"] } else { [".zmp", ".d.zmp"] };
    exts.iter().any(|ext| cache_dir.join(format!("{stem}{ext}")).exists())
}

fn unlink_lock_with_guard(lock_path: &Path, lf: fs::File) -> bool {
    let unlinked = fs::remove_file(lock_path).is_ok();
    drop(lf);
    #[cfg(windows)]
    if !unlinked {
        return fs::remove_file(lock_path).is_ok();
    }
    unlinked
}

fn remove_managed_cache_file(cache_dir: &Path, name: &str, p: &Path, mode: CachePruneMode) -> bool {
    if (name.starts_with("ws_") || name.starts_with("wtpool_"))
        && !name.contains(".tmp.")
        && !name.contains(".retire.")
    {
        let stem = name.split('.').next().unwrap_or("");
        let lock_path = cache_dir.join(format!("{stem}.lock"));
        if mode == CachePruneMode::ClearAll {
            let Ok(lf) = sys::open_private_rw(&lock_path, false) else { return false };
            if !verify_locked_identity(&lf, &lock_path) {
                return false;
            }
            if name.ends_with(".lock") {
                return unlink_lock_with_guard(p, lf);
            }
            let ok = fs::remove_file(p).is_ok();
            let _ = unlink_lock_with_guard(&lock_path, lf);
            return ok;
        }

        // `PruneExpired` / LRU mode: NEVER create a brand-new `.lock` file if none exists!
        if name.ends_with(".lock") {
            if stem_has_live_siblings(cache_dir, stem) {
                return false;
            }
            let Ok(lf) = open_existing_lock_nofollow(&lock_path) else { return false };
            if !verify_locked_identity(&lf, &lock_path) || stem_has_live_siblings(cache_dir, stem) {
                return false;
            }
            return unlink_lock_with_guard(p, lf);
        }

        return match open_existing_lock_nofollow(&lock_path) {
            Ok(lf) => {
                if !verify_locked_identity(&lf, &lock_path) {
                    return false;
                }
                let ok = fs::remove_file(p).is_ok();
                if !stem_has_live_siblings(cache_dir, stem) {
                    let _ = unlink_lock_with_guard(&lock_path, lf);
                } else {
                    drop(lf);
                }
                ok
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::remove_file(p).is_ok(),
            Err(_) => false,
        };
    }
    fs::remove_file(p).is_ok()
}

pub fn prune_cache_dir(cache_dir: &Path, mode: CachePruneMode) -> io::Result<CacheSummary> {
    prune_cache_dir_excluding(cache_dir, mode, None, None)
}

fn prune_cache_dir_excluding(
    cache_dir: &Path,
    mode: CachePruneMode,
    excl_a: Option<&str>,
    excl_b: Option<&str>,
) -> io::Result<CacheSummary> {
    let mut summary = CacheSummary::default();
    if !cache_dir.exists() {
        return Ok(summary);
    }
    let _gc_guard = match mode {
        CachePruneMode::StatusOnly => None,
        CachePruneMode::ClearAll => sys::acquire_exclusive_lock(&cache_dir.join("gc.lock")).ok(),
        CachePruneMode::PruneExpired => {
            let gc_lock_path = cache_dir.join("gc.lock");
            let Ok(f) = open_existing_lock_nofollow(&gc_lock_path)
                .or_else(|_| sys::open_private_rw(&gc_lock_path, false))
            else {
                return Ok(summary);
            };
            if sys::try_lock_exclusive(&f).is_err() {
                return Ok(summary);
            }
            Some(f)
        }
    };
    let Ok(rd) = fs::read_dir(cache_dir) else { return Ok(summary) };
    let now = sys::unix_now_secs();
    let mut entries: Vec<(String, bool, PathBuf, u64, u64)> = Vec::new();

    for ent in rd.flatten() {
        let p = ent.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
        if !is_managed_zmap_cache_file(name) {
            continue;
        }
        let Ok(meta) = stat_nofollow(&p) else { continue };
        let mtime = (meta.mtime_sec.max(0)) as u64;
        let age = now.saturating_sub(mtime);

        if meta.is_dir && !meta.is_symlink {
            if mode != CachePruneMode::StatusOnly
                && name.starts_with("update-tmp.")
                && age > 3600
                && fs::remove_dir_all(&p).is_ok()
            {
                summary.removed_files += 1;
            }
            continue;
        }
        if !meta.is_reg {
            continue;
        }
        let is_transient =
            name.contains(".tmp.") || name.contains(".retire.") || name.starts_with("update-tmp.");
        if mode == CachePruneMode::StatusOnly {
            if !name.ends_with(".lock") && !is_transient {
                summary.files += 1;
                summary.total_bytes += meta.size;
            }
            continue;
        }
        if is_transient {
            if age > 3600 && fs::remove_file(&p).is_ok() {
                summary.removed_files += 1;
                summary.removed_bytes += meta.size;
            }
            continue;
        }
        let is_lock = name.ends_with(".lock");
        let stem = name.split('.').next().unwrap_or(name).to_string();
        entries.push((stem, is_lock, p, meta.size, mtime));
    }

    if mode == CachePruneMode::StatusOnly {
        return Ok(summary);
    }

    // Group all sibling artifacts (`ws_<h>.{zmi,dirs,lock}` and `wtpool_<h>.{zmp,d.zmp,lock}`)
    // by stem so TTL uses `max(mtime)` across the stem's data files and never splits a base `.zmp`
    // from a newer `.d.zmp` delta (or `.zmi` from `.dirs`)!
    entries.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2))
    });

    type StemGroup = (u64, String, Vec<(PathBuf, u64)>);
    let mut lru_groups: Vec<StemGroup> = Vec::new();
    let mut scratch_bytes: u64 = 0;

    let mut idx = 0usize;
    while idx < entries.len() {
        let mut end = idx + 1;
        while end < entries.len() && entries[end].0 == entries[idx].0 {
            end += 1;
        }
        let group = &entries[idx..end];
        let stem = &group[0].0;
        let ttl = if stem.contains("_tmp_") { SCRATCH_TTL_SECS } else { NORMAL_TTL_SECS };
        let is_protected = excl_a == Some(stem.as_str()) || excl_b == Some(stem.as_str());
        let max_data_mt = group.iter().filter(|e| !e.1).map(|e| e.4).max();

        if let Some(stem_mt) = max_data_mt {
            let stem_age = now.saturating_sub(stem_mt);
            let is_obsolete_schema = !is_protected
                && mode != CachePruneMode::ClearAll
                && stem_age > 5
                && group.iter().any(|(_, is_lock, p, _, _)| {
                    if *is_lock {
                        return false;
                    }
                    let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                        return false;
                    };
                    if fname.ends_with(".zmi") {
                        !format::is_current_zmi_file(p)
                    } else if fname.ends_with(".zmp") {
                        !pool::is_current_zmp_file(p)
                    } else {
                        false
                    }
                });
            if !is_protected
                && (mode == CachePruneMode::ClearAll || stem_age > ttl || is_obsolete_schema)
            {
                let mut lock_blocked = false;
                for (_, is_lock, p, sz, _) in group {
                    if *is_lock {
                        if !lock_blocked && let Some(name) = p.file_name().and_then(|n| n.to_str())
                        {
                            let _ = remove_managed_cache_file(cache_dir, name, p, mode);
                        }
                        continue;
                    }
                    if lock_blocked {
                        summary.files += 1;
                        summary.total_bytes += *sz;
                        if stem.contains("_tmp_") {
                            scratch_bytes += *sz;
                        }
                        continue;
                    }
                    let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
                    if remove_managed_cache_file(cache_dir, name, p, mode) {
                        summary.removed_files += 1;
                        summary.removed_bytes += *sz;
                    } else {
                        lock_blocked = true;
                        summary.files += 1;
                        summary.total_bytes += *sz;
                        if stem.contains("_tmp_") {
                            scratch_bytes += *sz;
                        }
                    }
                }
            } else {
                let mut live_items = Vec::with_capacity(group.len());
                let mut stem_bytes = 0u64;
                for (_, is_lock, p, sz, _) in group {
                    if !*is_lock {
                        summary.files += 1;
                        summary.total_bytes += *sz;
                        stem_bytes += *sz;
                        live_items.push((p.clone(), *sz));
                    }
                }
                if stem.contains("_tmp_") {
                    scratch_bytes += stem_bytes;
                }
                if !is_protected && !live_items.is_empty() {
                    lru_groups.push((stem_mt.max(1), stem.clone(), live_items));
                }
            }
        } else if !is_protected {
            for (_, _, p, _, lmt) in group {
                if (mode == CachePruneMode::ClearAll || now.saturating_sub(*lmt) > ttl)
                    && let Some(name) = p.file_name().and_then(|n| n.to_str())
                {
                    let _ = remove_managed_cache_file(cache_dir, name, p, mode);
                }
            }
        }
        idx = end;
    }

    if summary.total_bytes > MAX_CACHE_TOTAL_BYTES || scratch_bytes > MAX_SCRATCH_CACHE_BYTES {
        // Evict ephemeral `*_tmp_*` stems BEFORE persistent `ws_*` / `wtpool_*` project caches.
        lru_groups.sort_unstable_by(|a, b| {
            let a_tmp = a.1.contains("_tmp_");
            let b_tmp = b.1.contains("_tmp_");
            b_tmp.cmp(&a_tmp).then_with(|| a.0.cmp(&b.0)).then_with(|| a.1.cmp(&b.1))
        });
        let mut live_scratch = scratch_bytes;
        for (stem_mt, stem, items) in lru_groups {
            let is_tmp = stem.contains("_tmp_");
            let over_total = summary.total_bytes > MAX_CACHE_TOTAL_BYTES;
            let over_scratch = is_tmp
                && live_scratch > MAX_SCRATCH_CACHE_BYTES
                && now.saturating_sub(stem_mt) > ACTIVE_SCRATCH_GRACE_SECS;
            if !over_total && !over_scratch {
                if !is_tmp {
                    break;
                }
                continue;
            }
            let mut all_removed = true;
            for (p, sz) in items {
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
                if remove_managed_cache_file(cache_dir, name, &p, mode) {
                    summary.total_bytes = summary.total_bytes.saturating_sub(sz);
                    if is_tmp {
                        live_scratch = live_scratch.saturating_sub(sz);
                    }
                    summary.files = summary.files.saturating_sub(1);
                    summary.removed_files += 1;
                    summary.removed_bytes += sz;
                } else {
                    all_removed = false;
                    break;
                }
            }
            if all_removed {
                let lock_name = format!("{stem}.lock");
                let lock_p = cache_dir.join(&lock_name);
                let _ = remove_managed_cache_file(cache_dir, &lock_name, &lock_p, mode);
            }
        }
    }

    Ok(summary)
}
