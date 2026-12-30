//! Pure-Rust Git worktree & `.git/index` (`DIRC` v2/v3/v4, SHA-1 & SHA-256) discovery,
//! hierarchical `.gitignore` matching, multi-level work-stealing parallel tree walking,
//! and 1-hop `openat`/`fstatat` VFS traversal.

use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use crate::{
    auth::fnv1a_128,
    model::Lang,
    sys::{FileMeta, is_umbrella_dir, read_source_bounded, stat_nofollow},
};

/// Discovered workspace root and optional Git worktree / common-dir metadata.
#[derive(Clone, Debug)]
pub struct WorkspaceInfo {
    pub root: PathBuf,
    pub git_dir: Option<PathBuf>,
    pub common_git_dir: Option<PathBuf>,
    pub is_linked_worktree: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct GitIndexEntry {
    pub ctime_sec: u32,
    pub ctime_nsec: u32,
    pub mtime_sec: u32,
    pub mtime_nsec: u32,
    pub ino: u32,
    pub size: u32,
    pub oid: [u8; 20],
    pub is_sha256: bool,
}

pub struct GitIndexMap {
    pub index_mtime_sec: i64,
    pub index_mtime_nsec: u32,
    pub entries: HashMap<u128, GitIndexEntry>,
}

#[inline]
fn is_racy_against_git_index(mtime_sec: i64, mtime_nsec: u32, idx_sec: i64, idx_nsec: u32) -> bool {
    if idx_sec <= 0 {
        return true;
    }
    if mtime_nsec != 0 && idx_nsec != 0 {
        (mtime_sec, mtime_nsec) >= (idx_sec, idx_nsec)
    } else {
        mtime_sec >= idx_sec
    }
}

impl GitIndexMap {
    /// Returns the 20-byte Git blob OID key if `meta` is provably stat-clean (matching Git's own
    /// `mtime` + `ctime` + `ino` + `size` + nanosecond racy-git checks).
    #[inline]
    pub fn clean_blob_oid(&self, rel_slash: &[u8], meta: &FileMeta) -> Option<[u8; 20]> {
        let e = self.entries.get(&fnv1a_128(rel_slash))?;
        entry_clean_oid(e, meta, self.index_mtime_sec, self.index_mtime_nsec)
    }

    /// Fast zero-syscall check used by `zmap outline --budget` when `.git/index` changed post-build.
    #[inline]
    pub fn is_stat_clean_disk_file(
        &self,
        rel_slash: &[u8],
        mtime_sec: i64,
        mtime_nsec: u32,
        size: u32,
        ino_lo: u32,
    ) -> bool {
        let Some(e) = self.entries.get(&fnv1a_128(rel_slash)) else {
            return false;
        };
        if e.mtime_sec == 0 || size != e.size || (mtime_sec as u32) != e.mtime_sec {
            return false;
        }
        if e.mtime_nsec != 0 && mtime_nsec != e.mtime_nsec {
            return false;
        }
        if e.ino != 0 && ino_lo != 0 && ino_lo != e.ino {
            return false;
        }
        let eff_nsec = if e.mtime_nsec == 0 { 0 } else { mtime_nsec };
        !is_racy_against_git_index(mtime_sec, eff_nsec, self.index_mtime_sec, self.index_mtime_nsec)
    }
}

/// `.git/index` OID match state: `1` = provably stat-clean SHA-1, `2` = racy-git SHA-1,
/// `3` = provably stat-clean SHA-256 (`RACY_TAG_STAT_ONLY` when older than `build_start - 2s`).
pub const GIT_OID_CLEAN: u8 = 1;
pub const GIT_OID_RACY: u8 = 2;
pub const GIT_OID_CLEAN_SHA256: u8 = 3;

#[inline]
fn entry_oid_state(
    e: &GitIndexEntry,
    meta: &FileMeta,
    idx_sec: i64,
    idx_nsec: u32,
) -> Option<([u8; 20], u8)> {
    if e.mtime_sec == 0 || meta.size != e.size as u64 {
        return None;
    }
    if (meta.mtime_sec as u32) != e.mtime_sec {
        return None;
    }
    if e.mtime_nsec != 0 && meta.mtime_nsec != e.mtime_nsec {
        return None;
    }
    #[cfg(unix)]
    {
        if e.ctime_sec == 0 || e.ino == 0 {
            return None;
        }
        if (meta.ctime_sec as u32) != e.ctime_sec {
            return None;
        }
        if e.ctime_nsec != 0 && meta.ctime_nsec != e.ctime_nsec {
            return None;
        }
        if meta.ino != 0 && (meta.ino as u32) != e.ino {
            return None;
        }
    }
    let eff_nsec = if e.mtime_nsec == 0 { 0 } else { meta.mtime_nsec };
    if is_racy_against_git_index(meta.mtime_sec, eff_nsec, idx_sec, idx_nsec) {
        if e.is_sha256 {
            return None;
        }
        return Some((e.oid, GIT_OID_RACY));
    }
    if e.is_sha256 {
        Some((e.oid, GIT_OID_CLEAN_SHA256))
    } else {
        Some((e.oid, GIT_OID_CLEAN))
    }
}

#[inline]
fn entry_clean_oid(
    e: &GitIndexEntry,
    meta: &FileMeta,
    idx_sec: i64,
    idx_nsec: u32,
) -> Option<[u8; 20]> {
    match entry_oid_state(e, meta, idx_sec, idx_nsec) {
        Some((oid, GIT_OID_CLEAN | GIT_OID_CLEAN_SHA256)) => Some(oid),
        _ => None,
    }
}

/// Discovers the workspace root starting at `start` (canonicalized), resolving linked `git worktree`
/// `.git` files and `commondir` without spawning `git`.
pub fn discover_workspace(start: &Path) -> io::Result<WorkspaceInfo> {
    let canon = fs::canonicalize(start)?;
    let base = if canon.is_file() { canon.parent().unwrap_or(&canon).to_path_buf() } else { canon };

    let mut cur: &Path = &base;
    loop {
        if is_umbrella_dir(cur) {
            break;
        }
        let dot_git = cur.join(".git");
        if let Ok(md) = fs::symlink_metadata(&dot_git) {
            if md.is_dir() {
                // Security: if `.git/commondir` exists inside `.git`, require full reciprocal
                // `<commondir>/worktrees/<wt>/gitdir` verification instead of falling back to `dot_git`!
                let has_commondir_file = fs::symlink_metadata(dot_git.join("commondir")).is_ok();
                let (common, is_linked) = if has_commondir_file {
                    let verified = resolve_commondir(&dot_git, &dot_git);
                    let linked = verified.as_ref() != Some(&dot_git);
                    (verified, linked)
                } else {
                    (Some(dot_git.clone()), false)
                };
                return Ok(WorkspaceInfo {
                    root: cur.to_path_buf(),
                    git_dir: Some(dot_git),
                    common_git_dir: common,
                    is_linked_worktree: is_linked,
                });
            } else if md.is_file()
                && let Some(git_dir) = parse_dot_git_file(&dot_git, cur)
            {
                let has_commondir_file = fs::symlink_metadata(git_dir.join("commondir")).is_ok();
                let verified_common = resolve_commondir(&git_dir, &dot_git);
                let trusted_standalone = !has_commondir_file
                    && (git_dir.starts_with(cur) || has_reciprocal_gitdir(&git_dir, &dot_git));
                if verified_common.is_some() || trusted_standalone {
                    let common = verified_common.or_else(|| Some(git_dir.clone()));
                    return Ok(WorkspaceInfo {
                        root: cur.to_path_buf(),
                        git_dir: Some(git_dir),
                        common_git_dir: common,
                        is_linked_worktree: true,
                    });
                }
            }
        }
        match cur.parent() {
            Some(p) if p != cur && !is_umbrella_dir(p) => cur = p,
            _ => break,
        }
    }

    Ok(WorkspaceInfo { root: base, git_dir: None, common_git_dir: None, is_linked_worktree: false })
}

fn parse_dot_git_file(dot_git_file: &Path, worktree_root: &Path) -> Option<PathBuf> {
    let raw = read_source_bounded(dot_git_file, 64 * 1024).ok()?;
    let text = std::str::from_utf8(&raw).ok()?.trim_end_matches(['\r', '\n']);
    if text.contains('\n') || text.contains('\r') || text.contains('\0') {
        return None;
    }
    let rel = text.strip_prefix("gitdir:")?.trim();
    if rel.is_empty() {
        return None;
    }
    let p = Path::new(rel);
    let resolved = if p.is_absolute() { p.to_path_buf() } else { worktree_root.join(p) };
    let canon = fs::canonicalize(&resolved).ok()?;
    if !stat_nofollow(&canon.join("HEAD")).is_ok_and(|m| m.is_reg) {
        return None;
    }
    Some(canon)
}

fn has_reciprocal_gitdir(git_dir: &Path, expected_dot_git: &Path) -> bool {
    let Ok(back_bytes) = read_source_bounded(&git_dir.join("gitdir"), 64 * 1024) else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(&back_bytes) else {
        return false;
    };
    let back_line = s.trim_end_matches(['\r', '\n']);
    if back_line.is_empty()
        || back_line.contains('\n')
        || back_line.contains('\r')
        || back_line.contains('\0')
    {
        return false;
    }
    let back_p = Path::new(back_line);
    let back_resolved =
        if back_p.is_absolute() { back_p.to_path_buf() } else { git_dir.join(back_p) };
    let (Ok(back_canon), Ok(exp_canon)) =
        (fs::canonicalize(&back_resolved), fs::canonicalize(expected_dot_git))
    else {
        return false;
    };
    back_canon == exp_canon
}

fn resolve_commondir(git_dir: &Path, expected_dot_git: &Path) -> Option<PathBuf> {
    let cd_file = git_dir.join("commondir");
    let raw_bytes = read_source_bounded(&cd_file, 64 * 1024).ok()?;
    let raw = std::str::from_utf8(&raw_bytes).ok()?;
    let rel = raw.trim_end_matches(['\r', '\n']);
    if rel.is_empty() || rel.contains('\n') || rel.contains('\r') || rel.contains('\0') {
        return None;
    }
    let joined = git_dir.join(rel);
    let canon = fs::canonicalize(&joined).ok()?;
    if canon != git_dir {
        let wt_name = git_dir.file_name()?;
        let wt_entry_dir = canon.join("worktrees").join(wt_name);
        if fs::canonicalize(&wt_entry_dir).ok().as_deref() != Some(git_dir) {
            return None;
        }
        if !has_reciprocal_gitdir(&wt_entry_dir, expected_dot_git) {
            return None;
        }
    }
    Some(canon)
}

/// Section-aware raw-byte check for `[extensions] objectformat = sha256` (handles UTF-8 BOM,
/// non-UTF-8 comments/user names, and single-line `[extensions] objectformat = sha256`).
fn has_sha256_object_format(dir: &Path) -> bool {
    let Ok(cfg) = read_source_bounded(&dir.join("config"), 256 * 1024) else {
        return false;
    };
    let body = cfg.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&cfg);
    let mut in_extensions = false;
    for raw_line in body.split(|&b| b == b'\n') {
        let mut line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let mut cut = line.len();
        let mut in_quote = false;
        let mut escaped = false;
        for (i, &c) in line.iter().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            if c == b'\\' {
                escaped = true;
                continue;
            }
            if c == b'"' {
                in_quote = !in_quote;
            } else if !in_quote && (c == b'#' || c == b';') {
                cut = i;
                break;
            }
        }
        line = line[..cut].trim_ascii();
        if line.is_empty() {
            continue;
        }
        if line[0] == b'['
            && let Some(close) = line.iter().position(|&b| b == b']')
        {
            let sec = line[1..close].trim_ascii();
            in_extensions = sec.eq_ignore_ascii_case(b"extensions");
            line = line[close + 1..].trim_ascii();
            if line.is_empty() {
                continue;
            }
        }
        if in_extensions
            && let Some(eq) = line.iter().position(|&b| b == b'=')
        {
            let k = line[..eq].trim_ascii();
            let mut v = line[eq + 1..].trim_ascii();
            if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' {
                v = &v[1..v.len() - 1];
            }
            if k.eq_ignore_ascii_case(b"objectformat") && v.eq_ignore_ascii_case(b"sha256") {
                return true;
            }
        }
    }
    false
}

fn visit_git_index_entries<F>(
    git_dir: &Path,
    common_git_dir: Option<&Path>,
    mut on_entry: F,
) -> Option<(i64, u32, usize)>
where
    F: FnMut(&[u8], GitIndexEntry, i64, u32),
{
    let idx_path = git_dir.join("index");
    let (data, stamp) = crate::sys::read_bounded_file_with_stamp(&idx_path, 256 << 20).ok()?;
    let is_sha256 = has_sha256_object_format(git_dir)
        || common_git_dir.is_some_and(|cd| cd != git_dir && has_sha256_object_format(cd));
    let oid_bytes = if is_sha256 { 32usize } else { 20usize };
    let min_file_len = 12 + oid_bytes;
    if stamp.size < min_file_len as u64 || data.len() < min_file_len || &data[0..4] != b"DIRC" {
        return None;
    }
    let meta = FileMeta {
        mtime_sec: stamp.mtime_sec,
        mtime_nsec: stamp.mtime_nsec,
        size: stamp.size,
        ..FileMeta::default()
    };
    let version = u32::from_be_bytes(data[4..8].try_into().ok()?);
    if !(2..=4).contains(&version) {
        return None;
    }
    let count = u32::from_be_bytes(data[8..12].try_into().ok()?) as usize;
    if count > 1_000_000 {
        return None;
    }
    let body_end = data.len().checked_sub(oid_bytes)?;
    let mut pos = 12usize;
    let mut prev_path: Vec<u8> = Vec::with_capacity(256);
    let base_hdr = 40 + oid_bytes + 2; // 62 for SHA-1, 74 for SHA-256

    for _ in 0..count {
        if pos + base_hdr > body_end {
            return None;
        }
        let ctime_sec = u32::from_be_bytes(data[pos..pos + 4].try_into().ok()?);
        let ctime_nsec = u32::from_be_bytes(data[pos + 4..pos + 8].try_into().ok()?);
        let mtime_sec = u32::from_be_bytes(data[pos + 8..pos + 12].try_into().ok()?);
        let mtime_nsec = u32::from_be_bytes(data[pos + 12..pos + 16].try_into().ok()?);
        let ino = u32::from_be_bytes(data[pos + 20..pos + 24].try_into().ok()?);
        let size = u32::from_be_bytes(data[pos + 36..pos + 40].try_into().ok()?);
        let mut oid = [0u8; 20];
        if is_sha256 {
            let full = &data[pos + 40..pos + 72];
            for k in 0..20 {
                oid[k] = full[k] ^ full[12 + k].rotate_left(3) ^ 0xA5;
            }
        } else {
            oid.copy_from_slice(&data[pos + 40..pos + 60]);
        }
        let flags_off = pos + 40 + oid_bytes;
        let flags = u16::from_be_bytes(data[flags_off..flags_off + 2].try_into().ok()?);
        let extended = version >= 3 && (flags & 0x4000) != 0;
        let hdr_len = if extended { base_hdr + 2 } else { base_hdr };
        if pos + hdr_len > body_end {
            return None;
        }
        let entry_start = pos;
        pos += hdr_len;

        if version == 4 {
            let mut strip_len: usize = 0;
            loop {
                if pos >= body_end {
                    return None;
                }
                let b = data[pos];
                pos += 1;
                strip_len = strip_len.checked_add((b & 0x7f) as usize)?;
                if (b & 0x80) == 0 {
                    break;
                }
                if strip_len > (usize::MAX >> 7) - 1 {
                    return None;
                }
                strip_len = (strip_len + 1) << 7;
            }
            let nul_rel = data[pos..body_end].iter().position(|&b| b == 0)?;
            let suffix = &data[pos..pos + nul_rel];
            pos += nul_rel + 1;
            let keep = prev_path.len().checked_sub(strip_len)?;
            if keep.saturating_add(suffix.len()) > 4096 {
                return None;
            }
            prev_path.truncate(keep);
            prev_path.extend_from_slice(suffix);
        } else {
            let nul_rel = data[pos..body_end].iter().position(|&b| b == 0)?;
            if nul_rel > 4096 {
                return None;
            }
            let path_slice = &data[pos..pos + nul_rel];
            prev_path.clear();
            prev_path.extend_from_slice(path_slice);
            let unpadded = (pos - entry_start) + nul_rel + 1;
            let padded = (unpadded + 7) & !7;
            if entry_start + padded > body_end {
                return None;
            }
            pos = entry_start + padded;
        }

        let stage = (flags >> 12) & 0x3;
        if stage == 0 && Lang::from_path_bytes(&prev_path).is_some() {
            on_entry(
                &prev_path,
                GitIndexEntry {
                    ctime_sec,
                    ctime_nsec,
                    mtime_sec,
                    mtime_nsec,
                    ino,
                    size,
                    oid,
                    is_sha256,
                },
                meta.mtime_sec,
                meta.mtime_nsec,
            );
        }
    }

    while pos + 8 <= body_end {
        let ext_len = u32::from_be_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        pos = pos.checked_add(8)?.checked_add(ext_len)?;
        if pos > body_end {
            return None;
        }
    }
    if pos != body_end {
        return None;
    }
    Some((meta.mtime_sec, meta.mtime_nsec, count))
}

/// Pure-Rust parser for `.git/index` (`DIRC` v2, v3, and v4 prefix-compressed SHA-1 & SHA-256 paths).
pub fn parse_git_index(git_dir: &Path, common_git_dir: Option<&Path>) -> Option<GitIndexMap> {
    let mut entries = HashMap::new();
    let (index_mtime_sec, index_mtime_nsec, _) =
        visit_git_index_entries(git_dir, common_git_dir, |path_bytes, entry, _, _| {
            entries.insert(fnv1a_128(path_bytes), entry);
        })?;
    Some(GitIndexMap { index_mtime_sec, index_mtime_nsec, entries })
}

/// Zero-`HashMap`, zero-intermediate-`Vec` streaming matcher: pairs `.git/index` entries directly
/// against sorted `files` in a single pass with 100% exact byte-for-byte path comparison.
pub fn match_clean_git_oids_streaming(
    git_dir: &Path,
    common_git_dir: Option<&Path>,
    files: &[DiscoveredFile],
) -> Option<(Vec<[u8; 20]>, Vec<u8>)> {
    let mut oids = vec![[0u8; 20]; files.len()];
    let mut present = vec![0u8; files.len()];
    let mut cursor = 0usize;

    visit_git_index_entries(git_dir, common_git_dir, |path_bytes, entry, idx_sec, idx_nsec| {
        let matched_fid =
            if cursor < files.len() && files[cursor].rel_slash.as_bytes() == path_bytes {
                let hit = cursor;
                cursor += 1;
                Some(hit)
            } else if let Ok(hit) =
                files[cursor..].binary_search_by(|df| df.rel_slash.as_bytes().cmp(path_bytes))
            {
                let abs_hit = cursor + hit;
                cursor = abs_hit + 1;
                Some(abs_hit)
            } else {
                files[..cursor].binary_search_by(|df| df.rel_slash.as_bytes().cmp(path_bytes)).ok()
            };

        if let Some(fid) = matched_fid
            && let Some((oid, state)) = entry_oid_state(&entry, &files[fid].meta, idx_sec, idx_nsec)
        {
            oids[fid] = oid;
            present[fid] = state;
        }
    })?;

    Some((oids, present))
}

// ==================== HIERARCHICAL IGNORE MATCHER ====================

#[derive(Clone)]
struct IgnoreRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    base_prefix: Box<[u8]>,
    pattern: Box<[u8]>,
}

impl IgnoreRule {
    fn matches(&self, rel_slash: &[u8], is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        let local = if self.base_prefix.is_empty() {
            rel_slash
        } else if let Some(rest) = rel_slash.strip_prefix(self.base_prefix.as_ref()) {
            rest
        } else {
            return false;
        };
        if self.anchored {
            glob_match(&self.pattern, local)
        } else if !self.pattern.contains(&b'/') {
            let base = local.rsplit(|&b| b == b'/').next().unwrap_or(local);
            glob_match(&self.pattern, base)
        } else {
            glob_match(&self.pattern, local)
        }
    }
}

fn glob_match(pat: &[u8], text: &[u8]) -> bool {
    let mut budget = 4096usize;
    glob_match_bounded(pat, text, true, 0, &mut budget)
}

fn glob_match_bounded(
    mut pat: &[u8],
    mut text: &[u8],
    mut at_seg_start: bool,
    depth: u8,
    budget: &mut usize,
) -> bool {
    if depth > 28 {
        return false;
    }
    loop {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;

        if pat.is_empty() {
            return text.is_empty();
        }
        if at_seg_start && (pat == b"**" || pat == b"**/") {
            return true;
        }
        if at_seg_start && let Some(mut after) = pat.strip_prefix(b"**/") {
            while let Some(rest) = after.strip_prefix(b"**/") {
                after = rest;
            }
            if after.is_empty() || after == b"**" {
                return true;
            }
            if glob_match_bounded(after, text, true, depth + 1, budget) {
                return true;
            }
            for (idx, &b) in text.iter().enumerate() {
                if b == b'/' && glob_match_bounded(after, &text[idx + 1..], true, depth + 1, budget)
                {
                    return true;
                }
            }
            return false;
        }
        if pat[0] == b'*' {
            let mut k = 1usize;
            while k < pat.len() && pat[k] == b'*' {
                k += 1;
            }
            let after = &pat[k..];
            let multi_seg = k >= 2 && at_seg_start && after.is_empty();
            if multi_seg {
                return true;
            }
            for idx in 0..=text.len() {
                if glob_match_bounded(
                    after,
                    &text[idx..],
                    if idx == 0 { at_seg_start } else { text[idx - 1] == b'/' },
                    depth + 1,
                    budget,
                ) {
                    return true;
                }
                if idx == text.len() || text[idx] == b'/' {
                    break;
                }
            }
            return false;
        }
        if text.is_empty() {
            return pat == b"/";
        }
        if pat[0] == b'\\' && pat.len() >= 2 {
            if pat[1] == text[0] {
                at_seg_start = text[0] == b'/';
                pat = &pat[2..];
                text = &text[1..];
                continue;
            }
            return false;
        }
        if pat[0] == b'['
            && let Some((matched, next_pat)) = match_char_class(&pat[1..], text[0])
        {
            if matched {
                at_seg_start = false;
                pat = next_pat;
                text = &text[1..];
                continue;
            }
            return false;
        }
        if (pat[0] == b'?' && text[0] != b'/') || pat[0] == text[0] {
            at_seg_start = text[0] == b'/';
            pat = &pat[1..];
            text = &text[1..];
        } else {
            return false;
        }
    }
}

fn match_char_class(rest: &[u8], ch: u8) -> Option<(bool, &[u8])> {
    if ch == b'/' || rest.is_empty() {
        return None;
    }
    let mut p = 0usize;
    let invert = matches!(rest[0], b'!' | b'^');
    if invert {
        p += 1;
    }
    let mut hit = false;
    let mut any = false;
    while p < rest.len() {
        if rest[p] == b']' && any {
            return Some((if invert { !hit } else { hit }, &rest[p + 1..]));
        }
        any = true;
        let lo = if rest[p] == b'\\' && p + 1 < rest.len() {
            p += 1;
            rest[p]
        } else {
            rest[p]
        };
        p += 1;
        if p + 1 < rest.len() && rest[p] == b'-' && rest[p + 1] != b']' {
            p += 1;
            let hi = if rest[p] == b'\\' && p + 1 < rest.len() {
                p += 1;
                rest[p]
            } else {
                rest[p]
            };
            p += 1;
            if ch >= lo && ch <= hi {
                hit = true;
            }
        } else if ch == lo {
            hit = true;
        }
    }
    None
}

const MAX_IGNORE_RULES: usize = 8192;

#[inline]
fn is_skippable_walk_err(e: &io::Error) -> bool {
    let kind_skip = matches!(
        e.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::NotADirectory
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::InvalidData
    );
    #[cfg(unix)]
    {
        #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
        let bsd_nosym = matches!(e.raw_os_error(), Some(libc::EMLINK));
        #[cfg(target_os = "netbsd")]
        let bsd_nosym = matches!(e.raw_os_error(), Some(libc::EFTYPE));
        #[cfg(not(any(target_os = "freebsd", target_os = "dragonfly", target_os = "netbsd")))]
        let bsd_nosym = false;
        kind_skip
            || bsd_nosym
            || matches!(
                e.raw_os_error(),
                Some(libc::ELOOP | libc::ENOTDIR | libc::ENOENT | libc::EACCES)
            )
    }
    #[cfg(windows)]
    {
        kind_skip || matches!(e.raw_os_error(), Some(3 | 5 | 123 | 267 | 1920 | 1921))
    }
    #[cfg(not(any(unix, windows)))]
    {
        kind_skip
    }
}

#[inline]
fn content_racy_tag31(bytes: &[u8]) -> u32 {
    crate::auth::fast_racy_hash31(bytes)
}

fn parse_ignore_bytes(raw: &[u8], base_prefix: &[u8], rules: &mut Vec<IgnoreRule>) -> u32 {
    let tag = content_racy_tag31(raw);
    if rules.len() >= MAX_IGNORE_RULES {
        return tag;
    }
    let body = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw);
    for line in body.split(|&b| b == b'\n') {
        if rules.len() >= MAX_IGNORE_RULES {
            break;
        }
        let mut s = line.strip_suffix(b"\r").unwrap_or(line);
        while s.first() == Some(&b' ') || s.first() == Some(&b'\t') {
            s = &s[1..];
        }
        if s.is_empty() || s[0] == b'#' {
            continue;
        }
        let negated = s[0] == b'!';
        if negated {
            s = &s[1..];
        }
        while s.ends_with(b" ") && !s.ends_with(b"\\ ") {
            s = &s[..s.len() - 1];
        }
        let dir_only = s.ends_with(b"/");
        if dir_only {
            s = &s[..s.len() - 1];
        }
        let leading_slash = s.starts_with(b"/");
        if leading_slash {
            s = &s[1..];
        }
        if s.is_empty() {
            continue;
        }
        let anchored = leading_slash || s.contains(&b'/');
        rules.push(IgnoreRule {
            negated,
            dir_only,
            anchored,
            base_prefix: base_prefix.into(),
            pattern: s.into(),
        });
    }
    tag
}

fn load_ignore_rel(
    root_h: &crate::sys::RootDirHandle,
    rel: &str,
    base_prefix: &[u8],
    rules: &mut Vec<IgnoreRule>,
) -> io::Result<u32> {
    let mut raw = Vec::new();
    match root_h.read_rel_bounded_into(rel, 1 << 20, &mut raw) {
        Ok(()) => Ok(parse_ignore_bytes(&raw, base_prefix, rules)),
        Err(e) if is_skippable_walk_err(&e) => Ok(RACY_TAG_UNREADABLE),
        Err(e) => Err(e),
    }
}

#[inline]
fn is_always_skipped_dir(name: &[u8]) -> bool {
    matches!(
        name,
        b".git"
            | b".hg"
            | b".svn"
            | b"node_modules"
            | b"target"
            | b"__pycache__"
            | b".venv"
            | b"venv"
            | b".mypy_cache"
            | b".pytest_cache"
            | b".ruff_cache"
            | b".next"
            | b".nuxt"
            | b".turbo"
            | b".cache"
            | b"dist"
            | b"build"
            | b"out"
            | b"coverage"
            | b"vendor"
    )
}

#[derive(Clone, Debug)]
pub struct DiscoveredFile {
    pub rel_slash: String,
    pub lang: Lang,
    pub meta: FileMeta,
}

#[allow(dead_code)]
#[inline]
fn dir_entry_mix64_bytes(bytes: &[u8], kind_b: u8) -> u64 {
    let mut h = 0xcbf29ce484222325u64 ^ (kind_b as u64);
    h = h.wrapping_mul(0x100000001b3);
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    let mut x = h;
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

#[inline]
fn dir_entry_mix64(fname: &std::ffi::OsStr, ft: &fs::FileType) -> u64 {
    let kind_b: u8 = if ft.is_dir() {
        1
    } else if ft.is_file() {
        2
    } else {
        0
    };
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        dir_entry_mix64_bytes(fname.as_bytes(), kind_b)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let mut h = 0xcbf29ce484222325u64 ^ (kind_b as u64);
        h = h.wrapping_mul(0x100000001b3);
        for u in fname.encode_wide() {
            for b in u.to_le_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        let mut x = h;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
        x ^ (x >> 31)
    }
    #[cfg(not(any(unix, windows)))]
    {
        dir_entry_mix64_bytes(fname.to_string_lossy().as_bytes(), kind_b)
    }
}

pub const RACY_TAG_UNVERIFIED: u32 = u32::MAX;
pub const RACY_TAG_UNREADABLE: u32 = 0xFFFF_FFFE;
pub const RACY_TAG_STAT_ONLY: u32 = 0xFFFF_FFFD;

#[inline]
fn fold_dir_acc_to_tag(acc: u64) -> u32 {
    let t = (acc as u32) ^ ((acc >> 32) as u32);
    if t >= RACY_TAG_STAT_ONLY { t & 0xFFFF_FFF0 } else { t }
}

/// Computes an order-independent 32-bit digest of all non-symlink entries in `rel` under `root_h`,
/// verifying `(dev, ino)` via nofollow `RootDirHandle` before and after `read_dir` (TOCTOU-proof).
pub fn compute_dir_listing_tag(
    root_h: &crate::sys::RootDirHandle,
    ws_root: &Path,
    rel: &str,
    expected: &FileMeta,
) -> io::Result<u32> {
    let abs_dir = if rel.is_empty() { ws_root.to_path_buf() } else { ws_root.join(rel) };
    let leaf_meta = root_h.stat_rel_nofollow(rel)?;
    if !leaf_meta.is_dir
        || (expected.ino != 0 && (leaf_meta.dev != expected.dev || leaf_meta.ino != expected.ino))
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "directory inode mismatch"));
    }
    let rd = match fs::read_dir(&abs_dir) {
        Ok(r) => r,
        Err(e) if is_skippable_walk_err(&e) => return Ok(RACY_TAG_UNREADABLE),
        Err(e) => return Err(e),
    };
    let mut acc = 0u64;
    for entry_res in rd {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) if is_skippable_walk_err(&e) => continue,
            Err(e) => return Err(e),
        };
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        acc = acc.wrapping_add(dir_entry_mix64(&entry.file_name(), &ft));
    }
    let post = root_h.stat_rel_nofollow(rel)?;
    if !post.is_dir || !post.same_version_as(expected) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "directory changed mid-scan"));
    }
    Ok(fold_dir_acc_to_tag(acc))
}

#[derive(Default)]
pub struct WalkedWorkspace {
    pub files: Vec<DiscoveredFile>,
    pub dirs: Vec<(String, FileMeta, u32)>,
    pub aux_files: Vec<(String, FileMeta, u32)>,
    pub git_exclude_metas: [Option<(FileMeta, u32)>; 2],
}

/// Convenience wrapper returning only discovered source files (used by `ctags -R <subdir>`).
pub fn walk_workspace_files(ws: &WorkspaceInfo) -> io::Result<Vec<DiscoveredFile>> {
    Ok(walk_workspace_tree(ws)?.files)
}

#[inline]
fn is_ignored_by(rules: &[IgnoreRule], rel_slash: &[u8], is_dir: bool) -> bool {
    for r in rules.iter().rev() {
        if r.matches(rel_slash, is_dir) {
            return !r.negated;
        }
    }
    false
}

struct ChildDirWork {
    abs_dir: PathBuf,
    rel: String,
    meta: FileMeta,
    key: (u64, u64),
    depth: usize,
}

struct FrontierTask {
    dir: ChildDirWork,
    rules: Vec<IgnoreRule>,
    ancestors: HashSet<(u64, u64)>,
}

/// Reusable per-worker scratch buffers so scanning 50,000 files allocates ZERO per-entry `OsString`s.
#[derive(Default)]
#[allow(dead_code)]
struct DirScratch {
    names: Vec<u8>,
    items: Vec<(u32, u16, u8, Option<FileMeta>)>,
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const HAS_FAST_UNIX_DTYPE: bool = true;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
#[allow(dead_code)]
const HAS_FAST_UNIX_DTYPE: bool = false;

/// Scans a single directory into `out`, `visited_dirs`, `aux_files`, and `child_dirs`, appending
/// any `.gitignore` / `.ignore` rules found in `self_rel` onto `rules` and returning `(saved_rules_len, open_dir_file)`.
#[allow(clippy::too_many_arguments, unused_variables)]
fn scan_single_dir(
    root_h: &crate::sys::RootDirHandle,
    #[cfg(unix)] parent_dir_fd: Option<libc::c_int>,
    abs_dir: &Path,
    self_rel: String,
    self_meta: FileMeta,
    depth: usize,
    rules: &mut Vec<IgnoreRule>,
    ancestors: &HashSet<(u64, u64)>,
    scratch: &mut DirScratch,
    out: &mut Vec<DiscoveredFile>,
    visited_dirs: &mut Vec<(String, FileMeta, u32)>,
    aux_files: &mut Vec<(String, FileMeta, u32)>,
    child_dirs: &mut Vec<ChildDirWork>,
) -> io::Result<(usize, Option<fs::File>)> {
    let saved_rules_len = rules.len();
    if depth > 40 {
        visited_dirs.push((self_rel, self_meta, RACY_TAG_STAT_ONLY));
        return Ok((saved_rules_len, None));
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    if HAS_FAST_UNIX_DTYPE
        && let Some(root_fd) = root_h.raw_dir_fd()
    {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let dir_file_res: io::Result<fs::File> = if self_rel.is_empty() {
            let dup = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
            if dup >= 0 {
                Ok(unsafe { fs::File::from_raw_fd(dup) })
            } else {
                Err(io::Error::last_os_error())
            }
        } else if let Some(pfd) = parent_dir_fd {
            let leaf = self_rel.rsplit('/').next().unwrap_or(&self_rel);
            if leaf.len() < 511 {
                let mut lbuf: std::mem::MaybeUninit<[u8; 512]> = std::mem::MaybeUninit::uninit();
                let ptr = lbuf.as_mut_ptr() as *mut u8;
                let fd = unsafe {
                    std::ptr::copy_nonoverlapping(leaf.as_ptr(), ptr, leaf.len());
                    *ptr.add(leaf.len()) = 0;
                    libc::openat(
                        pfd,
                        ptr as *const libc::c_char,
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                    )
                };
                if fd >= 0 {
                    Ok(unsafe { fs::File::from_raw_fd(fd) })
                } else {
                    Err(io::Error::last_os_error())
                }
            } else {
                crate::sys::open_rel_nosym_unix(root_fd, self_rel.as_bytes(), true)
            }
        } else {
            crate::sys::open_rel_nosym_unix(root_fd, self_rel.as_bytes(), true)
        };

        let dir_file = match dir_file_res {
            Ok(f) => f,
            Err(e) if is_skippable_walk_err(&e) => {
                visited_dirs.push((self_rel, self_meta, RACY_TAG_UNREADABLE));
                return Ok((saved_rules_len, None));
            }
            Err(e) => return Err(e),
        };
        let dir_fd = dir_file.as_raw_fd();
        let dup_for_dir = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_for_dir >= 0 {
            let dirp = unsafe { libc::fdopendir(dup_for_dir) };
            if !dirp.is_null() {
                scratch.names.clear();
                scratch.items.clear();
                let mut has_gitignore = false;
                let mut has_ignore = false;
                let mut dir_acc = 0u64;

                let mut readdir_failed: Option<io::Error> = None;
                loop {
                    crate::sys::clear_errno();
                    #[cfg(all(
                        target_os = "linux",
                        target_env = "gnu",
                        target_pointer_width = "32"
                    ))]
                    let dent = unsafe { libc::readdir64(dirp) };
                    #[cfg(not(all(
                        target_os = "linux",
                        target_env = "gnu",
                        target_pointer_width = "32"
                    )))]
                    let dent = unsafe { libc::readdir(dirp) };

                    if dent.is_null() {
                        let last = io::Error::last_os_error();
                        if last.raw_os_error().is_some_and(|e| e != 0) {
                            readdir_failed = Some(last);
                        }
                        break;
                    }
                    let c_name = unsafe { (&raw const (*dent).d_name).cast::<libc::c_char>() };
                    let name_b = unsafe { std::ffi::CStr::from_ptr(c_name).to_bytes() };
                    if name_b.is_empty() || name_b == b"." || name_b == b".." {
                        continue;
                    }
                    let dtype = unsafe { (*dent).d_type };
                    let (kind_b, cached_meta) = match dtype {
                        libc::DT_LNK => continue,
                        libc::DT_DIR => (1u8, None),
                        libc::DT_REG => (2u8, None),
                        libc::DT_UNKNOWN => {
                            let Ok(m) = crate::sys::fstatat_raw_fd(dir_fd, c_name) else {
                                continue;
                            };
                            if m.is_symlink {
                                continue;
                            }
                            let kb = if m.is_dir {
                                1
                            } else if m.is_reg {
                                2
                            } else {
                                0
                            };
                            (kb, Some(m))
                        }
                        _ => (0u8, None),
                    };

                    dir_acc = dir_acc.wrapping_add(dir_entry_mix64_bytes(name_b, kind_b));

                    if kind_b == 2 {
                        if !self_rel.is_empty() {
                            if name_b == b".gitignore" {
                                has_gitignore = true;
                                continue;
                            }
                            if name_b == b".ignore" {
                                has_ignore = true;
                                continue;
                            }
                        }
                        if name_b.ends_with(b".min.js")
                            || name_b.ends_with(b".bundle.js")
                            || Lang::from_path_bytes(name_b).is_none()
                        {
                            continue;
                        }
                    } else if kind_b == 1 {
                        if is_always_skipped_dir(name_b)
                            || (name_b[0] == b'.' && name_b != b".github")
                        {
                            continue;
                        }
                    } else {
                        continue;
                    }

                    if name_b.len() <= u16::MAX as usize
                        && std::str::from_utf8(name_b).is_ok()
                        && scratch.names.len() + name_b.len() < u32::MAX as usize
                    {
                        let off = scratch.names.len() as u32;
                        scratch.names.extend_from_slice(name_b);
                        scratch.names.push(0);
                        scratch.items.push((off, name_b.len() as u16, kind_b, cached_meta));
                    }
                }
                // Release glibc/libc `DIR*` buffer immediately BEFORE any child recursion!
                unsafe {
                    libc::closedir(dirp);
                }
                if let Some(e) = readdir_failed {
                    if is_skippable_walk_err(&e) {
                        visited_dirs.push((self_rel, self_meta, RACY_TAG_UNREADABLE));
                        return Ok((saved_rules_len, None));
                    }
                    return Err(e);
                }

                let rel_prefix = if self_rel.is_empty() {
                    String::new()
                } else {
                    format!("{self_rel}/")
                };
                visited_dirs.push((self_rel, self_meta, fold_dir_acc_to_tag(dir_acc)));

                if has_gitignore {
                    let ign_rel = format!("{rel_prefix}.gitignore");
                    if let Some(m) = crate::sys::fstatat_raw_fd(dir_fd, c".gitignore".as_ptr())
                        .ok()
                        .filter(|m| m.is_reg)
                    {
                        let tag = match load_ignore_rel(
                            root_h,
                            &ign_rel,
                            rel_prefix.as_bytes(),
                            rules,
                        ) {
                            Ok(t) => t,
                            Err(e) => {
                                rules.truncate(saved_rules_len);
                                return Err(e);
                            }
                        };
                        aux_files.push((ign_rel, m, tag));
                    }
                }
                if has_ignore {
                    let ign_rel = format!("{rel_prefix}.ignore");
                    if let Some(m) = crate::sys::fstatat_raw_fd(dir_fd, c".ignore".as_ptr())
                        .ok()
                        .filter(|m| m.is_reg)
                    {
                        let tag =
                            match load_ignore_rel(root_h, &ign_rel, rel_prefix.as_bytes(), rules) {
                                Ok(t) => t,
                                Err(e) => {
                                    rules.truncate(saved_rules_len);
                                    return Err(e);
                                }
                            };
                        aux_files.push((ign_rel, m, tag));
                    }
                }

                for &(off, nlen, kind_b, cached_meta) in &scratch.items {
                    let start = off as usize;
                    let name_b = &scratch.names[start..start + nlen as usize];
                    let name_str = unsafe { std::str::from_utf8_unchecked(name_b) };
                    let c_name = unsafe { scratch.names.as_ptr().add(start) as *const libc::c_char };

                    if kind_b == 1 {
                        let mut child_rel =
                            String::with_capacity(rel_prefix.len() + name_str.len());
                        child_rel.push_str(&rel_prefix);
                        child_rel.push_str(name_str);
                        if is_ignored_by(rules, child_rel.as_bytes(), true) {
                            continue;
                        }
                        let Some(meta) = cached_meta
                            .or_else(|| crate::sys::fstatat_raw_fd(dir_fd, c_name).ok())
                        else {
                            continue;
                        };
                        if meta.is_symlink || !meta.is_dir {
                            continue;
                        }
                        let key = (meta.dev, meta.ino);
                        if meta.ino != 0 && ancestors.contains(&key) {
                            visited_dirs.push((child_rel, meta, RACY_TAG_STAT_ONLY));
                            continue;
                        }
                        child_dirs.push(ChildDirWork {
                            abs_dir: abs_dir.join(name_str),
                            rel: child_rel,
                            meta,
                            key,
                            depth: depth + 1,
                        });
                    } else if kind_b == 2 {
                        let Some(lang) = Lang::from_path_bytes(name_b) else { continue };
                        let mut child_rel =
                            String::with_capacity(rel_prefix.len() + name_str.len());
                        child_rel.push_str(&rel_prefix);
                        child_rel.push_str(name_str);
                        if is_ignored_by(rules, child_rel.as_bytes(), false) {
                            continue;
                        }
                        let Some(meta) = cached_meta
                            .or_else(|| crate::sys::fstatat_raw_fd(dir_fd, c_name).ok())
                        else {
                            continue;
                        };
                        if meta.is_reg {
                            if meta.size <= crate::sys::MAX_SOURCE_FILE_BYTES as u64 {
                                out.push(DiscoveredFile { rel_slash: child_rel, lang, meta });
                            } else {
                                aux_files.push((child_rel, meta, RACY_TAG_STAT_ONLY));
                            }
                        }
                    }
                }

                // Keep `dir_file` open up to depth 12 so child `openat`s run in 1 VFS hop while
                // bounding total open FDs across 16 workers to <= 192!
                let keep_fd = if depth <= 12 && !child_dirs.is_empty() {
                    Some(dir_file)
                } else {
                    None
                };
                return Ok((saved_rules_len, keep_fd));
            } else {
                unsafe {
                    libc::close(dup_for_dir);
                }
            }
        }
    }

    // Portable multi-OS fallback (Windows `FindNextFileW` zero-extra-syscall `entry.metadata()`,
    // Illumos/Solaris, and any non-`RootDirHandle` environment)
    let rd = match fs::read_dir(abs_dir) {
        Ok(r) => r,
        Err(e) if is_skippable_walk_err(&e) => {
            visited_dirs.push((self_rel, self_meta, RACY_TAG_UNREADABLE));
            return Ok((saved_rules_len, None));
        }
        Err(e) => return Err(e),
    };

    let mut entries: Vec<(std::ffi::OsString, fs::FileType, Option<FileMeta>)> =
        Vec::with_capacity(16);
    let mut has_gitignore = false;
    let mut has_ignore = false;
    let mut dir_acc = 0u64;
    for entry_res in rd {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) if is_skippable_walk_err(&e) => continue,
            Err(e) => return Err(e),
        };
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let fname = entry.file_name();
        dir_acc = dir_acc.wrapping_add(dir_entry_mix64(&fname, &ft));
        if !self_rel.is_empty() && ft.is_file() {
            if fname == ".gitignore" {
                has_gitignore = true;
                continue;
            }
            if fname == ".ignore" {
                has_ignore = true;
                continue;
            }
        }
        #[cfg(not(unix))]
        let inline_meta = entry
            .metadata()
            .ok()
            .map(|m| crate::sys::file_meta_from_std_meta_non_unix(&m));
        #[cfg(unix)]
        let inline_meta = None;
        entries.push((fname, ft, inline_meta));
    }

    let rel_prefix = if self_rel.is_empty() { String::new() } else { format!("{self_rel}/") };
    visited_dirs.push((self_rel, self_meta, fold_dir_acc_to_tag(dir_acc)));

    if has_gitignore {
        let ign_rel = format!("{rel_prefix}.gitignore");
        if let Some(m) = root_h.stat_rel_nofollow(&ign_rel).ok().filter(|m| m.is_reg) {
            let tag = match load_ignore_rel(root_h, &ign_rel, rel_prefix.as_bytes(), rules) {
                Ok(t) => t,
                Err(e) => {
                    rules.truncate(saved_rules_len);
                    return Err(e);
                }
            };
            aux_files.push((ign_rel, m, tag));
        }
    }
    if has_ignore {
        let ign_rel = format!("{rel_prefix}.ignore");
        if let Some(m) = root_h.stat_rel_nofollow(&ign_rel).ok().filter(|m| m.is_reg) {
            let tag = match load_ignore_rel(root_h, &ign_rel, rel_prefix.as_bytes(), rules) {
                Ok(t) => t,
                Err(e) => {
                    rules.truncate(saved_rules_len);
                    return Err(e);
                }
            };
            aux_files.push((ign_rel, m, tag));
        }
    }

    for (fname, ft, inline_meta) in entries {
        let Some(name_str) = fname.to_str() else { continue };
        let name_b = name_str.as_bytes();
        if name_b.is_empty() {
            continue;
        }
        if ft.is_dir() {
            if is_always_skipped_dir(name_b) || (name_b[0] == b'.' && name_b != b".github") {
                continue;
            }
            let mut child_rel = String::with_capacity(rel_prefix.len() + name_str.len());
            child_rel.push_str(&rel_prefix);
            child_rel.push_str(name_str);
            if is_ignored_by(rules, child_rel.as_bytes(), true) {
                continue;
            }
            #[allow(unused_mut)]
            let Some(mut meta) =
                inline_meta.or_else(|| root_h.stat_rel_nofollow(&child_rel).ok())
            else {
                continue;
            };
            if meta.is_symlink || !meta.is_dir {
                continue;
            }
            let child_abs = abs_dir.join(name_str);
            #[cfg(windows)]
            crate::sys::enrich_dir_identity_win(&child_abs, &mut meta);
            let key = (meta.dev, meta.ino);
            if meta.ino != 0 && ancestors.contains(&key) {
                visited_dirs.push((child_rel, meta, RACY_TAG_STAT_ONLY));
                continue;
            }
            child_dirs.push(ChildDirWork {
                abs_dir: child_abs,
                rel: child_rel,
                meta,
                key,
                depth: depth + 1,
            });
        } else if ft.is_file() {
            if name_str.ends_with(".min.js") || name_str.ends_with(".bundle.js") {
                continue;
            }
            let Some(lang) = Lang::from_path_bytes(name_b) else { continue };
            let mut child_rel = String::with_capacity(rel_prefix.len() + name_str.len());
            child_rel.push_str(&rel_prefix);
            child_rel.push_str(name_str);
            if is_ignored_by(rules, child_rel.as_bytes(), false) {
                continue;
            }
            let Some(meta) = inline_meta.or_else(|| root_h.stat_rel_nofollow(&child_rel).ok())
            else {
                continue;
            };
            if meta.is_reg {
                if meta.size <= crate::sys::MAX_SOURCE_FILE_BYTES as u64 {
                    out.push(DiscoveredFile { rel_slash: child_rel, lang, meta });
                } else {
                    aux_files.push((child_rel, meta, RACY_TAG_STAT_ONLY));
                }
            }
        }
    }

    Ok((saved_rules_len, None))
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_rec(
    root_h: &crate::sys::RootDirHandle,
    #[cfg(unix)] parent_dir_fd: Option<libc::c_int>,
    work: ChildDirWork,
    rules: &mut Vec<IgnoreRule>,
    ancestors: &mut HashSet<(u64, u64)>,
    scratch: &mut DirScratch,
    out: &mut Vec<DiscoveredFile>,
    visited_dirs: &mut Vec<(String, FileMeta, u32)>,
    aux_files: &mut Vec<(String, FileMeta, u32)>,
) -> io::Result<()> {
    let inserted = work.key.1 != 0 && ancestors.insert(work.key);
    let mut children = Vec::new();
    let (saved_rules_len, open_dir_file) = scan_single_dir(
        root_h,
        #[cfg(unix)]
        parent_dir_fd,
        &work.abs_dir,
        work.rel,
        work.meta,
        work.depth,
        rules,
        ancestors,
        scratch,
        out,
        visited_dirs,
        aux_files,
        &mut children,
    )?;

    #[cfg(unix)]
    let cur_fd = {
        use std::os::unix::io::AsRawFd;
        open_dir_file.as_ref().map(|f| f.as_raw_fd())
    };
    #[cfg(not(unix))]
    let _ = &open_dir_file;

    for child in children {
        if let Err(e) = walk_dir_rec(
            root_h,
            #[cfg(unix)]
            cur_fd,
            child,
            rules,
            ancestors,
            scratch,
            out,
            visited_dirs,
            aux_files,
        ) {
            rules.truncate(saved_rules_len);
            if inserted {
                ancestors.remove(&work.key);
            }
            return Err(e);
        }
    }

    drop(open_dir_file);
    rules.truncate(saved_rules_len);
    if inserted {
        ancestors.remove(&work.key);
    }
    Ok(())
}

/// Walks `ws.root` returning discovered source files, all visited relative directories with their
/// pre-`read_dir` `FileMeta` stamps + order-independent `dir_listing_tag`, and all ignore stamps.
pub fn walk_workspace_tree(ws: &WorkspaceInfo) -> io::Result<WalkedWorkspace> {
    let mut rules = Vec::with_capacity(64);
    let mut git_exclude_metas: [Option<(FileMeta, u32)>; 2] = [None, None];
    if let Some(gd) = &ws.git_dir {
        let excl = gd.join("info/exclude");
        if let Ok(m) = stat_nofollow(&excl)
            && m.is_reg
        {
            let tag = match read_source_bounded(&excl, 1 << 20) {
                Ok(b) => parse_ignore_bytes(&b, b"", &mut rules),
                Err(e) if is_skippable_walk_err(&e) => RACY_TAG_UNREADABLE,
                Err(e) => return Err(e),
            };
            git_exclude_metas[0] = Some((m, tag));
        }
    }
    if let Some(cd) = &ws.common_git_dir
        && ws.git_dir.as_ref() != Some(cd)
    {
        let excl = cd.join("info/exclude");
        if let Ok(m) = stat_nofollow(&excl)
            && m.is_reg
        {
            let tag = match read_source_bounded(&excl, 1 << 20) {
                Ok(b) => parse_ignore_bytes(&b, b"", &mut rules),
                Err(e) if is_skippable_walk_err(&e) => RACY_TAG_UNREADABLE,
                Err(e) => return Err(e),
            };
            git_exclude_metas[1] = Some((m, tag));
        }
    }

    let mut out = Vec::with_capacity(512);
    let mut visited_dirs: Vec<(String, FileMeta, u32)> = Vec::with_capacity(64);
    let mut aux_files: Vec<(String, FileMeta, u32)> = Vec::with_capacity(16);
    let mut root_ancestors: HashSet<(u64, u64)> = HashSet::with_capacity(32);
    let root_h = crate::sys::RootDirHandle::open(&ws.root);

    for root_ign in [".gitignore", ".ignore"] {
        if let Ok(m) = root_h.stat_rel_nofollow(root_ign)
            && m.is_reg
        {
            let tag = load_ignore_rel(&root_h, root_ign, b"", &mut rules)?;
            aux_files.push((root_ign.to_string(), m, tag));
        }
    }
    if let Ok(m) = root_h.stat_rel_nofollow(".gitattributes")
        && m.is_reg
    {
        let mut raw = Vec::new();
        let tag = root_h
            .read_rel_bounded_into(".gitattributes", 1 << 20, &mut raw)
            .map(|()| content_racy_tag31(&raw))
            .unwrap_or(RACY_TAG_UNREADABLE);
        aux_files.push((".gitattributes".to_string(), m, tag));
    }

    #[allow(unused_mut)]
    let mut root_meta = root_h.stat_rel_nofollow("")?;
    #[cfg(windows)]
    crate::sys::enrich_dir_identity_win(&ws.root, &mut root_meta);
    if root_meta.ino != 0 {
        root_ancestors.insert((root_meta.dev, root_meta.ino));
    }

    let mut scratch = DirScratch::default();
    let mut root_children = Vec::new();
    let (_, root_open_fd) = scan_single_dir(
        &root_h,
        #[cfg(unix)]
        None,
        &ws.root,
        String::new(),
        root_meta,
        0,
        &mut rules,
        &root_ancestors,
        &mut scratch,
        &mut out,
        &mut visited_dirs,
        &mut aux_files,
        &mut root_children,
    )?;
    drop(root_open_fd);

    let target_threads = crate::sys::worker_threads();
    let target_frontier = (target_threads * 3).max(8);

    let mut frontier: Vec<FrontierTask> = root_children
        .into_iter()
        .map(|dir| FrontierTask {
            dir,
            rules: rules.clone(),
            ancestors: root_ancestors.clone(),
        })
        .collect();

    // Multi-level BFS frontier expansion: when a repository nests everything inside a single
    // `src/`, `packages/`, or `crates/` directory (`frontier.len() == 1`), expand up to 4 levels
    // until `frontier.len() >= target_threads * 3` so ALL CPU cores walk subtrees in parallel!
    if target_threads > 1 {
        for _bfs_level in 0..4 {
            if frontier.is_empty() || frontier.len() >= target_frontier {
                break;
            }
            let mut next_frontier = Vec::with_capacity(frontier.len() * 4);
            for mut task in frontier {
                if task.dir.key.1 != 0 {
                    task.ancestors.insert(task.dir.key);
                }
                let mut kids = Vec::new();
                let (_, open_f) = scan_single_dir(
                    &root_h,
                    #[cfg(unix)]
                    None,
                    &task.dir.abs_dir,
                    task.dir.rel,
                    task.dir.meta,
                    task.dir.depth,
                    &mut task.rules,
                    &task.ancestors,
                    &mut scratch,
                    &mut out,
                    &mut visited_dirs,
                    &mut aux_files,
                    &mut kids,
                )?;
                drop(open_f);
                let klen = kids.len();
                for (idx, kid) in kids.into_iter().enumerate() {
                    if idx + 1 == klen {
                        next_frontier.push(FrontierTask {
                            dir: kid,
                            rules: std::mem::take(&mut task.rules),
                            ancestors: std::mem::take(&mut task.ancestors),
                        });
                    } else {
                        next_frontier.push(FrontierTask {
                            dir: kid,
                            rules: task.rules.clone(),
                            ancestors: task.ancestors.clone(),
                        });
                    }
                }
            }
            frontier = next_frontier;
        }
    }

    if frontier.len() <= 1 || target_threads <= 1 {
        for mut task in frontier {
            walk_dir_rec(
                &root_h,
                #[cfg(unix)]
                None,
                task.dir,
                &mut task.rules,
                &mut task.ancestors,
                &mut scratch,
                &mut out,
                &mut visited_dirs,
                &mut aux_files,
            )?;
        }
    } else {
        let helpers = target_threads.min(frontier.len()).saturating_sub(1);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let frontier_slots: Vec<std::sync::Mutex<Option<FrontierTask>>> =
            frontier.into_iter().map(|t| std::sync::Mutex::new(Some(t))).collect();
        let slots_ref = &frontier_slots;
        let root_ref = &root_h;

        type SubWalkPart = io::Result<(
            Vec<DiscoveredFile>,
            Vec<(String, FileMeta, u32)>,
            Vec<(String, FileMeta, u32)>,
        )>;
        let run_walk_worker = || -> SubWalkPart {
            let mut f_out = Vec::with_capacity(256);
            let mut d_out = Vec::with_capacity(32);
            let mut a_out = Vec::new();
            let mut w_scratch = DirScratch::default();
            loop {
                let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if idx >= slots_ref.len() {
                    break;
                }
                let Some(mut task) = slots_ref[idx].lock().ok().and_then(|mut g| g.take()) else {
                    continue;
                };
                walk_dir_rec(
                    root_ref,
                    #[cfg(unix)]
                    None,
                    task.dir,
                    &mut task.rules,
                    &mut task.ancestors,
                    &mut w_scratch,
                    &mut f_out,
                    &mut d_out,
                    &mut a_out,
                )?;
            }
            Ok((f_out, d_out, a_out))
        };
        let parts: Vec<SubWalkPart> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(helpers);
            for _ in 0..helpers {
                if let Ok(h) = std::thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn_scoped(s, run_walk_worker)
                {
                    handles.push(h);
                } else {
                    break;
                }
            }
            let mut res: Vec<SubWalkPart> = Vec::with_capacity(handles.len() + 1);
            res.push(run_walk_worker());
            for h in handles {
                if let Ok(p) = h.join() {
                    res.push(p);
                }
            }
            res
        });
        for part in parts {
            let (mut pf, mut pd, mut pa) = part?;
            out.append(&mut pf);
            visited_dirs.append(&mut pd);
            aux_files.append(&mut pa);
        }
    }

    out.sort_unstable_by(|a, b| a.rel_slash.cmp(&b.rel_slash));
    visited_dirs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    visited_dirs.dedup_by(|a, b| a.0 == b.0);
    aux_files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    aux_files.dedup_by(|a, b| a.0 == b.0);
    Ok(WalkedWorkspace { files: out, dirs: visited_dirs, aux_files, git_exclude_metas })
}

fn config_has_untrusted_exec_hooks(dir: &Path) -> bool {
    for name in ["config", "config.worktree"] {
        let cfg = match read_source_bounded(&dir.join(name), 256 * 1024) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return true,
        };
        let lower: Vec<u8> = cfg.iter().map(|b| b.to_ascii_lowercase()).collect();
        for needle in [
            b"[filter".as_slice(),
            b"[include".as_slice(),
            b"[diff".as_slice(),
            b"promisor".as_slice(),
            b"partialclone".as_slice(),
            b"sshcommand".as_slice(),
            b"uploadpack".as_slice(),
            b"fsmonitor".as_slice(),
            b"hookspath".as_slice(),
        ] {
            if lower.windows(needle.len()).any(|w| w == needle) {
                return true;
            }
        }
    }
    false
}

#[cfg(unix)]
fn is_owned_by_current_user(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let me = crate::sys::euid();
    fs::symlink_metadata(p).is_ok_and(|md| md.uid() == me)
}

#[cfg(not(unix))]
fn is_owned_by_current_user(_p: &Path) -> bool {
    true
}

/// Returns relative `/` paths currently modified vs `HEAD` (or vs `.git/index` stat-cleanliness if
/// `git` is absent or `.git/config` defines custom filters/includes/promisors), used by `zmap impact --git-diff`.
pub fn git_dirty_paths(ws: &WorkspaceInfo) -> HashSet<String> {
    let mut dirty = HashSet::new();
    let Some(gd) = &ws.git_dir else {
        return dirty;
    };
    if let Some(cd) = ws.common_git_dir.as_deref()
        && stat_nofollow(&gd.join("HEAD")).is_ok_and(|m| m.is_reg)
        && cd.join("objects").is_dir()
        && cd.join("refs").is_dir()
        && is_owned_by_current_user(gd)
        && is_owned_by_current_user(cd)
        && !config_has_untrusted_exec_hooks(gd)
        && !config_has_untrusted_exec_hooks(cd)
    {
        let keep_index_env = std::env::var_os("GIT_INDEX_FILE").is_some_and(|idx_os| {
            let p = Path::new(&idx_os);
            let full = if p.is_absolute() { p.to_path_buf() } else { ws.root.join(p) };
            full.parent().and_then(|par| fs::canonicalize(par).ok()).as_deref()
                == Some(gd.as_path())
        });
        let mut cmd = Command::new("git");
        for k in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_NAMESPACE",
        ] {
            cmd.env_remove(k);
        }
        if !keep_index_env {
            cmd.env_remove("GIT_INDEX_FILE");
        }
        if let Ok(out) = cmd
            .env("GIT_COMMON_DIR", cd)
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-c", "core.fsmonitor=", "--no-optional-locks", "--git-dir"])
            .arg(gd)
            .arg("--work-tree")
            .arg(&ws.root)
            .args(["status", "--porcelain=v1", "-z", "-uall", "--ignore-submodules=all"])
            .output()
            && out.status.success()
        {
            let mut fields = out.stdout.split(|&b| b == 0);
            while let Some(rec) = fields.next() {
                if rec.len() <= 3 {
                    continue;
                }
                let xy = &rec[0..2];
                let path_bytes = &rec[3..];
                if let Ok(s) = std::str::from_utf8(path_bytes) {
                    dirty.insert(s.replace('\\', "/"));
                }
                if (matches!(xy[0], b'R' | b'C') || matches!(xy[1], b'R' | b'C'))
                    && let Some(orig) = fields.next()
                    && !orig.is_empty()
                    && let Ok(os) = std::str::from_utf8(orig)
                {
                    dirty.insert(os.replace('\\', "/"));
                }
            }
            return dirty;
        }
    }

    if let Some(gi) = parse_git_index(gd, ws.common_git_dir.as_deref())
        && let Ok(files) = walk_workspace_files(ws)
    {
        for df in files {
            if gi.clean_blob_oid(df.rel_slash.as_bytes(), &df.meta).is_none() {
                dirty.insert(df.rel_slash);
            }
        }
    }
    dirty
}
