//! Workspace index lifecycle: cache keys, singleflight `flock` build coordination, parallel
//! sub-3ms freshness verification (files + watched directories), corrupt-MAC fail-closed recovery,
//! and lazy TTL/LRU cache pruning (`14d` normal, `1d` scratch, `512 MiB` cap).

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
        AuthKey, fnv1a_128, hex128, keyed_fast_hash64, load_or_create_auth_key, random_build_tag,
        siphash24_keyed,
    },
    git::WorkspaceInfo,
    index::{
        build::{BuildStats, build_workspace_index},
        format::{DiskFile, IndexCorruptError, MappedIndex},
    },
    sys::{self, FileMeta, is_umbrella_dir, stat_nofollow},
};

pub const MAX_CACHE_TOTAL_BYTES: u64 = 512 << 20; // 512 MiB
pub const NORMAL_TTL_SECS: u64 = 14 * 86_400; // 14 days
pub const SCRATCH_TTL_SECS: u64 = 86_400; // 1 day

pub struct OpenIndexResult {
    pub ws: WorkspaceInfo,
    pub index: MappedIndex,
    pub index_path: PathBuf,
    pub cache_dir: PathBuf,
    pub rebuilt: bool,
    pub build_stats: Option<BuildStats>,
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

pub fn cache_paths_for(ws: &WorkspaceInfo) -> io::Result<CachePaths> {
    cache_paths_for_in(ws, None)
}

pub fn cache_paths_for_in(
    ws: &WorkspaceInfo,
    cache_override: Option<&Path>,
) -> io::Result<CachePaths> {
    let cache_dir = sys::ensure_cache_root_or(cache_override)?;
    let ws_hash = hex128(path_hash128(&ws.root));
    let is_scratch = is_scratch_like_path(&ws.root);
    let prefix = if is_scratch { "ws_tmp_" } else { "ws_" };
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
        (None, None)
    };

    Ok(CachePaths { cache_dir, index_stem, index_path, dirs_path, lock_path, pool_stem, pool_path })
}

fn is_scratch_like_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.contains("/scratch/")
        || s.contains("/zmap-test-")
        || s.starts_with("/tmp/")
        || s.contains("\\Temp\\")
}

const DIRS_MAGIC: &[u8; 8] = b"ZMAPDIR8";
const DIRS_BODY_DOMAIN: u64 = 0x5A4D_4449_5253_3038;
const DIRS_HDR_BYTES: usize = 88;
const STAMP_REC_BYTES: usize = 38;

#[inline]
pub(crate) fn content_racy_tag(bytes: &[u8]) -> u32 {
    crate::auth::fast_racy_hash31(bytes)
}

#[inline]
pub(crate) fn git_oid_racy_tag(oid: &[u8; 20]) -> u32 {
    let v = u32::from_le_bytes([oid[0], oid[1], oid[2], oid[3]]) | 0x8000_0000;
    if v >= crate::git::RACY_TAG_STAT_ONLY { v & 0xFFFF_FFF0 } else { v }
}

fn current_git_exclude_metas(ws: &WorkspaceInfo) -> [Option<(PathBuf, FileMeta)>; 2] {
    let mut out = [None, None];
    if let Some(gd) = &ws.git_dir {
        let excl = gd.join("info/exclude");
        if let Ok(m) = stat_nofollow(&excl)
            && m.is_reg
        {
            out[0] = Some((excl, m));
        }
    }
    if let Some(cd) = &ws.common_git_dir
        && ws.git_dir.as_ref() != Some(cd)
    {
        let excl = cd.join("info/exclude");
        if let Ok(m) = stat_nofollow(&excl)
            && m.is_reg
        {
            out[1] = Some((excl, m));
        }
    }
    out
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

/// Stages a zero-copy `Mmap`-able flat freshness table (`ZMAPDIR8`) bound to `file_id_tag` with
/// full-payload keyed NH-SipHash MAC authentication (`DIRS_BODY_DOMAIN`), pre-`read_dir` directory
/// stamps + order-independent `dir_listing_tag`, per-file `racy_tag` for Git-style sub-50ms coarse
/// kernel timer disambiguation, `ctime_hash` permission/inode-change tracking, and `.gitignore` /
/// `.ignore` / `.git/info/exclude` stamps.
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
    let mut payload: Vec<u8> = Vec::with_capacity(recs_bytes + total_est * 28);
    let mut str_arena: Vec<u8> = Vec::with_capacity(total_est * 28);
    let mut dir_cnt = 0u32;
    let mut file_cnt = 0u32;
    let mut aux_cnt = 0u32;

    for (d, dm, dtag) in rel_dirs {
        if d.len() > u16::MAX as usize {
            continue;
        }
        let off = str_arena.len() as u32;
        str_arena.extend_from_slice(d.as_bytes());
        payload.extend_from_slice(&dm.mtime_sec.to_le_bytes());
        payload.extend_from_slice(&dm.mtime_nsec.to_le_bytes());
        payload.extend_from_slice(&u64::MAX.to_le_bytes());
        payload.extend_from_slice(&(dm.ino as u32).to_le_bytes());
        payload.extend_from_slice(&dm.ctime_hash().to_le_bytes());
        payload.extend_from_slice(&dtag.to_le_bytes());
        payload.extend_from_slice(&off.to_le_bytes());
        payload.extend_from_slice(&(d.len() as u16).to_le_bytes());
        dir_cnt += 1;
    }

    for (fid, df) in disk_files.iter().enumerate() {
        let s = df.path.off as usize;
        let e = s + df.path.len as usize;
        let rel = &interner_buf[s..e];
        if rel.is_empty() || rel.len() > u16::MAX as usize {
            continue;
        }
        let off = str_arena.len() as u32;
        str_arena.extend_from_slice(rel);
        let ch = file_ctime_hashes.get(fid).copied().unwrap_or(0);
        let rtag = file_racy_tags.get(fid).copied().unwrap_or(u32::MAX);
        payload.extend_from_slice(&df.mtime_sec.to_le_bytes());
        payload.extend_from_slice(&df.mtime_nsec.to_le_bytes());
        payload.extend_from_slice(&(df.size as u64).to_le_bytes());
        payload.extend_from_slice(&df.ino_lo.to_le_bytes());
        payload.extend_from_slice(&ch.to_le_bytes());
        payload.extend_from_slice(&rtag.to_le_bytes());
        payload.extend_from_slice(&off.to_le_bytes());
        payload.extend_from_slice(&(rel.len() as u16).to_le_bytes());
        file_cnt += 1;
    }

    for (af, am, atag) in aux_files {
        if af.is_empty() || af.len() > u16::MAX as usize {
            continue;
        }
        let off = str_arena.len() as u32;
        str_arena.extend_from_slice(af.as_bytes());
        payload.extend_from_slice(&am.mtime_sec.to_le_bytes());
        payload.extend_from_slice(&am.mtime_nsec.to_le_bytes());
        payload.extend_from_slice(&am.size.to_le_bytes());
        payload.extend_from_slice(&(am.ino as u32).to_le_bytes());
        payload.extend_from_slice(&am.ctime_hash().to_le_bytes());
        payload.extend_from_slice(&atag.to_le_bytes());
        payload.extend_from_slice(&off.to_le_bytes());
        payload.extend_from_slice(&(af.len() as u16).to_le_bytes());
        aux_cnt += 1;
    }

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
        drop(bw);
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

/// Returns `true` if every watched directory, every indexed file, and every ignore file still
/// matches disk metadata (including `ctime_hash` for `chmod`/permission transitions and Git-style
/// `racy_tag` content/directory-listing verification inside the `±50ms` coarse-tick window).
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
    let stored_hdr_mac = u64::from_le_bytes(mmap[80..88].try_into().unwrap());
    if (siphash24_keyed(auth_key, &mmap[0..80]) ^ stored_hdr_mac) != 0 {
        return Ok(false);
    }
    let stamp_tag = u64::from_le_bytes(mmap[64..72].try_into().unwrap());
    if stamp_tag != idx.trailer.file_id_tag {
        return Ok(false);
    }
    let stored_body_mac = u64::from_le_bytes(mmap[72..80].try_into().unwrap());
    let actual_body_mac =
        keyed_fast_hash64(auth_key, DIRS_BODY_DOMAIN ^ stamp_tag, &mmap[DIRS_HDR_BYTES..]);
    if (actual_body_mac ^ stored_body_mac) != 0 {
        return Ok(false);
    }
    let dir_cnt = u32::from_le_bytes(mmap[8..12].try_into().unwrap()) as usize;
    let file_cnt = u32::from_le_bytes(mmap[12..16].try_into().unwrap()) as usize;
    let aux_cnt = u32::from_le_bytes(mmap[16..20].try_into().unwrap()) as usize;
    if file_cnt != idx.trailer.files.count as usize {
        return Ok(false);
    }

    let start_sec = i64::from_le_bytes(mmap[32..40].try_into().unwrap());
    let start_ns = u32::from_le_bytes(mmap[40..44].try_into().unwrap());
    let finish_ns = u32::from_le_bytes(mmap[44..48].try_into().unwrap());
    let finish_sec = i64::from_le_bytes(mmap[48..56].try_into().unwrap());
    let exp_excl_tags = [
        u32::from_le_bytes(mmap[56..60].try_into().unwrap()),
        u32::from_le_bytes(mmap[60..64].try_into().unwrap()),
    ];
    let exp_excl_mask = mmap[20];
    let exp_excl_digest = u64::from_le_bytes(mmap[24..32].try_into().unwrap());
    let cur_excl = current_git_exclude_metas(ws);
    let plain_cur_excl =
        [cur_excl[0].as_ref().map(|(_, m)| *m), cur_excl[1].as_ref().map(|(_, m)| *m)];
    let (cur_mask, cur_digest) = encode_exclude_digest(&plain_cur_excl, auth_key);
    if cur_mask != exp_excl_mask || (cur_digest ^ exp_excl_digest) != 0 {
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
                if exp_excl_tags[slot] == u32::MAX {
                    return Ok(false);
                }
                let Ok(raw) = sys::read_source_bounded(excl_path, 1 << 20) else {
                    return Ok(false);
                };
                if content_racy_tag(&raw) != exp_excl_tags[slot] {
                    return Ok(false);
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

    let check_item =
        |i: usize, racy_buf: &mut Vec<u8>, saw_racy: &mut bool, max_sec: &mut i64| -> bool {
            let p = i * STAMP_REC_BYTES;
            let exp_sec = i64::from_le_bytes(recs[p..p + 8].try_into().unwrap());
            let exp_ns = u32::from_le_bytes(recs[p + 8..p + 12].try_into().unwrap());
            let f_sz = u64::from_le_bytes(recs[p + 12..p + 20].try_into().unwrap());
            let f_ino = u32::from_le_bytes(recs[p + 20..p + 24].try_into().unwrap());
            let exp_ch = u32::from_le_bytes(recs[p + 24..p + 28].try_into().unwrap());
            let racy_tag = u32::from_le_bytes(recs[p + 28..p + 32].try_into().unwrap());
            let off = u32::from_le_bytes(recs[p + 32..p + 36].try_into().unwrap()) as usize;
            let len = u16::from_le_bytes(recs[p + 36..p + 38].try_into().unwrap()) as usize;
            let Some(end_str) = off.checked_add(len) else {
                return false;
            };
            if end_str > str_arena.len() {
                return false;
            }
            let Ok(rel) = std::str::from_utf8(&str_arena[off..end_str]) else {
                return false;
            };
            if sys::is_invalid_rel_path(rel) {
                return false;
            }
            if i >= dir_cnt && rel.is_empty() {
                return false;
            }
            let Ok(m) = root_h.stat_rel_nofollow(rel) else {
                return false;
            };
            let meta_ok = if i < dir_cnt {
                m.is_dir
                    && m.mtime_sec == exp_sec
                    && m.mtime_nsec == exp_ns
                    && (f_ino == 0 || (m.ino as u32) == f_ino)
                    && m.ctime_hash() == exp_ch
            } else {
                m.is_reg
                    && m.mtime_sec == exp_sec
                    && m.mtime_nsec == exp_ns
                    && m.size == f_sz
                    && (m.ino as u32) == f_ino
                    && m.ctime_hash() == exp_ch
            };
            if !meta_ok {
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
            let item_max_bytes =
                if i >= dir_cnt + file_cnt { 1 << 20 } else { sys::MAX_SOURCE_FILE_BYTES };
            if i < dir_cnt {
                crate::git::compute_dir_listing_tag(&root_h, &ws.root, rel, &m).ok()
                    == Some(racy_tag)
            } else if racy_tag == crate::git::RACY_TAG_UNREADABLE {
                matches!(
                    root_h.read_rel_bounded_with_meta(rel, item_max_bytes, racy_buf),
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
                    root_h.read_rel_bounded_with_meta(rel, item_max_bytes, racy_buf)
                else {
                    return false;
                };
                if !post.same_version_as(&pre)
                    || pre.mtime_sec != exp_sec
                    || pre.mtime_nsec != exp_ns
                    || pre.size != f_sz
                {
                    return false;
                }
                let cur_tag = if (racy_tag & 0x8000_0000) != 0 {
                    git_oid_racy_tag(&crate::auth::git_blob_sha1(racy_buf))
                } else {
                    content_racy_tag(racy_buf)
                };
                cur_tag == racy_tag
            }
        };

    let (fresh, had_racy, max_sec) = if total <= 2048 {
        let mut racy_buf = Vec::new();
        let mut saw_racy = had_racy_excl;
        let mut max_s = max_excl_sec;
        let mut ok = true;
        for i in 0..total {
            if !check_item(i, &mut racy_buf, &mut saw_racy, &mut max_s) {
                ok = false;
                break;
            }
        }
        (ok, saw_racy, max_s)
    } else {
        use std::sync::atomic::AtomicI64;
        let helpers = sys::worker_threads().min(6).min(total.div_ceil(2048)).saturating_sub(1);
        let next = AtomicUsize::new(0);
        let stale = AtomicBool::new(false);
        let any_racy = AtomicBool::new(had_racy_excl);
        let global_max = AtomicI64::new(max_excl_sec);

        let worker = || {
            let mut racy_buf = Vec::new();
            let mut local_racy = false;
            let mut local_max = i64::MIN;
            while !stale.load(Ordering::Relaxed) {
                let base = next.fetch_add(1024, Ordering::Relaxed);
                if base >= total {
                    break;
                }
                let end = (base + 1024).min(total);
                for i in base..end {
                    if !check_item(i, &mut racy_buf, &mut local_racy, &mut local_max) {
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
                let _ = std::thread::Builder::new().stack_size(128 * 1024).spawn_scoped(s, worker);
            }
            worker();
        });

        (
            !stale.load(Ordering::Relaxed),
            any_racy.load(Ordering::Relaxed),
            global_max.load(Ordering::Relaxed),
        )
    };

    if fresh && had_racy {
        let now_sec = sys::unix_now_secs() as i64;
        let hi_win = finish_sec.max(start_sec);
        // Once wall clock has advanced > 2s past `[start .. finish]` AND > 2s past every verified
        // entry's `mtime_sec`, re-stamp `.dirs` header window so subsequent warm queries never
        // re-read or re-hash those files again (0 file reads, pure `statx` metadata)!
        if now_sec > hi_win.saturating_add(2) && max_sec < now_sec.saturating_sub(2) {
            let lock_path = dirs_path.with_extension("lock");
            if let Ok(lf) = sys::open_private_rw(&lock_path, false)
                && lf.try_lock().is_ok()
                && stat_nofollow(dirs_path).is_ok_and(|cur_m| cur_m.same_version_as(&meta))
            {
                let mut updated = mmap.to_vec();
                drop(mmap);
                updated[32..40].copy_from_slice(&now_sec.to_le_bytes());
                updated[40..44].copy_from_slice(&0u32.to_le_bytes());
                updated[44..48].copy_from_slice(&0u32.to_le_bytes());
                updated[48..56].copy_from_slice(&now_sec.to_le_bytes());
                let hdr_mac = siphash24_keyed(auth_key, &updated[0..80]);
                updated[80..88].copy_from_slice(&hdr_mac.to_le_bytes());
                let _ = sys::atomic_write_private(dirs_path, "dirs_age", &updated, false);
                return Ok(true);
            }
        }
    }

    Ok(fresh)
}

/// Opens a fresh authenticated `MappedIndex` for `target_dir`, building or rebuilding under a
/// singleflight `flock` if missing, stale, or MAC-corrupted.
///
/// Refuses to scan broad umbrella directories (`/`, `/home`, `/home/pedro`, `~/Desktop`, etc.) with
/// `io::ErrorKind::PermissionDenied` (mapped to exit code `2` in CLI).
pub fn open_or_build_index(target_dir: &Path, force_rebuild: bool) -> io::Result<OpenIndexResult> {
    open_or_build_index_in(target_dir, force_rebuild, None)
}

pub fn open_or_build_index_in(
    target_dir: &Path,
    force_rebuild: bool,
    cache_override: Option<&Path>,
) -> io::Result<OpenIndexResult> {
    let canon = fs::canonicalize(target_dir)?;
    let check_dir = if canon.is_file() { canon.parent().unwrap_or(&canon) } else { &canon };
    if is_umbrella_dir(check_dir) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to index broad umbrella directory '{}' without a project root; cd into a project first",
                check_dir.display()
            ),
        ));
    }

    let ws = crate::git::discover_workspace(&canon)?;
    if is_umbrella_dir(&ws.root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to index broad umbrella directory '{}'; cd into a project repository first",
                ws.root.display()
            ),
        ));
    }

    let cp = cache_paths_for_in(&ws, cache_override)?;
    let auth_key = load_or_create_auth_key(&cp.cache_dir)?;

    // Fast lock-free warm open when index exists and passes MAC + freshness check
    let mut prev_tag: Option<u64> = None;
    if !force_rebuild && let Ok(idx) = MappedIndex::open(&cp.index_path, &auth_key) {
        prev_tag = Some(idx.trailer.file_id_tag);
        if matches!(is_index_fresh(&ws, &idx, &cp.dirs_path, &auth_key), Ok(true)) {
            return Ok(OpenIndexResult {
                ws,
                index: idx,
                index_path: cp.index_path,
                cache_dir: cp.cache_dir,
                rebuilt: false,
                build_stats: None,
            });
        }
    }

    // Acquire singleflight lock so 100 concurrent agents in the same worktree build ONCE!
    let mut lock = sys::acquire_exclusive_lock(&cp.lock_path)?;

    // Bounded singleflight loop: if a peer just built a brand-new `file_id_tag`, release `lock`
    // IMMEDIATELY so all queued swarm agents wake up in microseconds and run `is_index_fresh`
    // concurrently; if an edit landed mid-build, re-lock AND re-check `MappedIndex::open` so only
    // ONE waiter rebuilds while the other 98 reuse that waiter's new index!
    if !force_rebuild {
        for attempt in 0..3 {
            if let Ok(idx) = MappedIndex::open(&cp.index_path, &auth_key) {
                if attempt < 2 && Some(idx.trailer.file_id_tag) != prev_tag {
                    prev_tag = Some(idx.trailer.file_id_tag);
                    drop(lock);
                    if matches!(is_index_fresh(&ws, &idx, &cp.dirs_path, &auth_key), Ok(true)) {
                        return Ok(OpenIndexResult {
                            ws,
                            index: idx,
                            index_path: cp.index_path,
                            cache_dir: cp.cache_dir,
                            rebuilt: false,
                            build_stats: None,
                        });
                    }
                    lock = sys::acquire_exclusive_lock(&cp.lock_path)?;
                    continue;
                } else if matches!(is_index_fresh(&ws, &idx, &cp.dirs_path, &auth_key), Ok(true)) {
                    return Ok(OpenIndexResult {
                        ws,
                        index: idx,
                        index_path: cp.index_path,
                        cache_dir: cp.cache_dir,
                        rebuilt: false,
                        build_stats: None,
                    });
                }
            }
            break;
        }
    }

    let res = build_locked(&ws, &cp, &auth_key, force_rebuild);
    drop(lock);
    res
}

/// Forces an immediate singleflight rebuild after a lazy 4-KiB page MAC failure mid-query (`fail-closed`).
/// Callers MUST drop their corrupted `MappedIndex` BEFORE calling this so Windows never enters
/// `DELETE_PENDING`. Double-checks `corrupt_file_id_tag` in a parallel-wakeup singleflight loop!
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
    let auth_key = load_or_create_auth_key(&cp.cache_dir)?;
    let mut lock = sys::acquire_exclusive_lock(&cp.lock_path)?;
    let mut seen_tag = corrupt_file_id_tag;
    for attempt in 0..3 {
        if let Ok(idx) = MappedIndex::open(&cp.index_path, &auth_key)
            && idx.trailer.file_id_tag != corrupt_file_id_tag
        {
            if attempt < 2 && idx.trailer.file_id_tag != seen_tag {
                seen_tag = idx.trailer.file_id_tag;
                drop(lock);
                if matches!(is_index_fresh(ws, &idx, &cp.dirs_path, &auth_key), Ok(true)) {
                    return Ok(OpenIndexResult {
                        ws: ws.clone(),
                        index: idx,
                        index_path: cp.index_path,
                        cache_dir: cp.cache_dir,
                        rebuilt: false,
                        build_stats: None,
                    });
                }
                lock = sys::acquire_exclusive_lock(&cp.lock_path)?;
                continue;
            } else if matches!(is_index_fresh(ws, &idx, &cp.dirs_path, &auth_key), Ok(true)) {
                return Ok(OpenIndexResult {
                    ws: ws.clone(),
                    index: idx,
                    index_path: cp.index_path,
                    cache_dir: cp.cache_dir,
                    rebuilt: false,
                    build_stats: None,
                });
            }
        }
        break;
    }
    let res = build_locked(ws, &cp, &auth_key, true);
    drop(lock);
    res
}

fn build_locked(
    ws: &WorkspaceInfo,
    cp: &CachePaths,
    auth_key: &AuthKey,
    bypass_pool_read: bool,
) -> io::Result<OpenIndexResult> {
    // Probabilistic 1-in-16 lazy cache GC on cold/stale rebuilds only (zero overhead on warm queries)
    if (sys::unix_now_secs() & 15) == 0 {
        let _ = prune_cache_dir(&cp.cache_dir, CachePruneMode::PruneExpired);
    }
    let file_id_tag = random_build_tag(ws.root.to_string_lossy().as_bytes());
    let stats = build_workspace_index(ws, cp, bypass_pool_read, auth_key, file_id_tag)?;
    let idx = MappedIndex::open(&cp.index_path, auth_key).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "newly built ZMAPIDX1 failed MAC open")
    })?;

    Ok(OpenIndexResult {
        ws: ws.clone(),
        index: idx,
        index_path: cp.index_path.clone(),
        cache_dir: cp.cache_dir.clone(),
        rebuilt: true,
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
    if name.starts_with("ws_") || name.starts_with("wtpool_") {
        return name.ends_with(".zmi")
            || name.ends_with(".dirs")
            || name.ends_with(".zmp")
            || name.ends_with(".lock")
            || name.contains(".tmp.")
            || name.contains(".retire.");
    }
    name.starts_with("dirs.tmp.")
        || name.starts_with("dirs.zmap.tmp.")
        || name.starts_with("dirs_age.")
        || name.starts_with("stats.json.tmp.")
        || name.starts_with("stats.zmap.tmp.")
        || name.starts_with("stats.retire.")
        || name.starts_with("telemetry.json.tmp.")
        || name.starts_with("zmap.key.tmp.")
        || name.starts_with("zmap.key.zmap.tmp.")
        || name.starts_with("zmap.retire.")
}

/// Unlinks `p` ONLY if no concurrent builder currently holds the stem's `.lock` file (`ws_*.lock`
/// or `wtpool_*.lock`). Prevents `--cache clear` from unlinking a `.zmi` mid-`build_locked` AND
/// safely reaps idle `.lock` files with post-lock inode verification so zero lock inodes leak!
fn remove_managed_cache_file(cache_dir: &Path, name: &str, p: &Path, mode: CachePruneMode) -> bool {
    if (name.starts_with("ws_") || name.starts_with("wtpool_"))
        && !name.contains(".tmp.")
        && !name.contains(".retire.")
    {
        let stem = name.split('.').next().unwrap_or("");
        let lock_path = cache_dir.join(format!("{stem}.lock"));
        let mut lock_guard = None;
        if lock_path.exists() {
            let Ok(lf) = sys::open_private_rw(&lock_path, false) else {
                return false;
            };
            if lf.try_lock().is_err() {
                return false;
            }
            lock_guard = Some(lf);
        }
        if name.ends_with(".lock") {
            let Some(ref lf) = lock_guard else {
                return false;
            };
            // Verify locked fd still matches `p`'s inode on disk and no live artifact uses this stem
            if let (Ok(fd_m), Ok(path_m)) = (lf.metadata(), stat_nofollow(p))
                && sys::same_file_identity(&fd_m, &path_m)
            {
                if mode != CachePruneMode::ClearAll {
                    let has_live = if stem.starts_with("ws_") {
                        cache_dir.join(format!("{stem}.zmi")).exists()
                            || cache_dir.join(format!("{stem}.dirs")).exists()
                    } else {
                        cache_dir.join(format!("{stem}.zmp")).exists()
                            || cache_dir.join(format!("{stem}.d.zmp")).exists()
                    };
                    if has_live {
                        return false;
                    }
                }
                return fs::remove_file(p).is_ok();
            }
            return false;
        }
        let ok = fs::remove_file(p).is_ok();
        drop(lock_guard);
        return ok;
    }
    fs::remove_file(p).is_ok()
}

/// Inspects or prunes `~/.cache/zmap/v1` according to `14d` (`1d` scratch) TTL and `512 MiB` LRU cap.
pub fn prune_cache_dir(cache_dir: &Path, mode: CachePruneMode) -> io::Result<CacheSummary> {
    let mut summary = CacheSummary::default();
    if !cache_dir.exists() {
        return Ok(summary);
    }
    let _gc_guard = match mode {
        CachePruneMode::StatusOnly => None,
        CachePruneMode::ClearAll => {
            let gc_lock_path = cache_dir.join("gc.lock");
            sys::acquire_exclusive_lock(&gc_lock_path).ok()
        }
        CachePruneMode::PruneExpired => {
            let gc_lock_path = cache_dir.join("gc.lock");
            let Ok(f) = sys::open_private_rw(&gc_lock_path, false) else {
                return Ok(summary);
            };
            if f.try_lock().is_err() {
                return Ok(summary);
            }
            Some(f)
        }
    };
    let Ok(rd) = fs::read_dir(cache_dir) else {
        return Ok(summary);
    };
    let now = sys::unix_now_secs();
    let mut live: Vec<(PathBuf, u64, u64)> = Vec::new();

    for ent in rd.flatten() {
        let p = ent.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
        if !is_managed_zmap_cache_file(name) {
            continue;
        }
        let Ok(meta) = stat_nofollow(&p) else { continue };
        if !meta.is_reg {
            continue;
        }
        if mode == CachePruneMode::StatusOnly {
            if !name.ends_with(".lock") && !name.contains(".tmp.") && !name.contains(".retire.") {
                summary.files += 1;
                summary.total_bytes += meta.size;
            }
            continue;
        }
        let mtime = (meta.mtime_sec.max(0)) as u64;
        let age = now.saturating_sub(mtime);
        // Never unlink active `.tmp.` / `.retire.` staging files from in-flight writers unless stale (> 1h)
        if name.contains(".tmp.") || name.contains(".retire.") {
            if age > 3600 && fs::remove_file(&p).is_ok() {
                summary.removed_files += 1;
                summary.removed_bytes += meta.size;
            }
            continue;
        }
        let ttl = if name.contains("_tmp_") { SCRATCH_TTL_SECS } else { NORMAL_TTL_SECS };
        if name.ends_with(".lock") {
            // Defer `.lock` files until after `.zmi`/`.dirs`/`.zmp` are processed!
            live.push((
                p,
                meta.size,
                if mode == CachePruneMode::ClearAll || age > ttl { 0 } else { u64::MAX },
            ));
            continue;
        }

        if mode == CachePruneMode::ClearAll || age > ttl {
            if remove_managed_cache_file(cache_dir, name, &p, mode) {
                summary.removed_files += 1;
                summary.removed_bytes += meta.size;
            }
        } else {
            summary.files += 1;
            summary.total_bytes += meta.size;
            live.push((p, meta.size, mtime.max(1)));
        }
    }

    // Reap idle expired/cleared `.lock` files AFTER data artifacts have been unlinked
    let mut non_lock_live: Vec<(PathBuf, u64, u64)> = Vec::with_capacity(live.len());
    for (p, sz, mt) in live {
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
        if name.ends_with(".lock") {
            if mt == 0 {
                let _ = remove_managed_cache_file(cache_dir, name, &p, mode);
            }
        } else {
            non_lock_live.push((p, sz, mt));
        }
    }

    if mode != CachePruneMode::StatusOnly && summary.total_bytes > MAX_CACHE_TOTAL_BYTES {
        // Evict oldest mtime first until <= MAX_CACHE_TOTAL_BYTES
        non_lock_live.sort_unstable_by_key(|&(_, _, mt)| mt);
        for (p, sz, _) in non_lock_live {
            if summary.total_bytes <= MAX_CACHE_TOTAL_BYTES {
                break;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
            if remove_managed_cache_file(cache_dir, name, &p, mode) {
                summary.total_bytes = summary.total_bytes.saturating_sub(sz);
                summary.files = summary.files.saturating_sub(1);
                summary.removed_files += 1;
                summary.removed_bytes += sz;
            }
        }
    }

    Ok(summary)
}
