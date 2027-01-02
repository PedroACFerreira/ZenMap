//! Transitive blast-radius (`impact`), surgical declaration/file/range extraction (`slice`),
//! and PageRank-sorted file listing (`files`).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt::Write as _,
    path::Path,
};

use crate::{
    git::{WorkspaceInfo, git_dirty_paths},
    index::format::{
        DiskFile, DiskSym, FILE_FLAG_DIRTY, FILE_FLAG_TEST, IndexCorruptError, MappedIndex,
    },
    model::{
        Lang, ParsedUnit, REF_FLAG_TEST, RefKind, SYM_FLAG_EXPORTED, SYM_FLAG_PROTOTYPE,
        SYM_FLAG_REEXPORT, SYM_FLAG_TEST, SymKind,
    },
    query::{
        OutlineOpts, disp, file_matches_lang, find_member_line_in_type_span, find_ranked_defs,
        find_ranked_defs_ext, index_has_scope_prefix, is_conflicting_call_qualifier, is_ident_byte,
        jput, parse_qualified_or_path_query, path_matches_filter, path_seg_match, push_json_str,
        run_outline_ext, split_qualified_query, strip_raw_ident,
    },
    scan::{ScannerScratch, scan_source},
    simd::{active_tier, build_line_offsets},
    stats::SliceMissKind,
    sys::{self, MAX_SOURCE_FILE_BYTES},
};

#[derive(Clone, Debug)]
pub struct ImpactOpts {
    pub target: Option<String>,
    pub git_diff: bool,
    pub max_depth: usize,
    pub json: bool,
}

// ==================== 4. IMPACT ====================

#[inline]
pub(crate) fn rel_has_path_suffix(rel: &str, suffix: &str) -> bool {
    rel.len() > suffix.len()
        && rel.ends_with(suffix)
        && rel.as_bytes()[rel.len() - suffix.len() - 1] == b'/'
}

pub(crate) fn raw_is_redundant_repo_self(ws_root: &Path, raw: &str) -> bool {
    let clean = raw.trim().trim_start_matches("./").trim_matches(['/', '\\']);
    !clean.is_empty()
        && ws_root
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|rn| clean == rn && !ws_root.join(rn).exists())
}

fn strip_redundant_repo_prefix(ws_root: &Path, rel: &str) -> String {
    let mut cur = rel;
    while let Some(rest) = cur.strip_prefix("../") {
        cur = rest;
    }
    let trimmed = cur.trim_end_matches('/');
    if let Some(rn) = ws_root.file_name().and_then(|n| n.to_str())
        && !rn.is_empty()
        && !ws_root.join(rn).exists()
    {
        if trimmed == rn {
            return String::new();
        }
        if let Some(rest) = cur.strip_prefix(rn).and_then(|r| r.strip_prefix('/')) {
            return rest.to_string();
        }
    }
    rel.to_string()
}

pub(crate) fn has_glob_meta(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.contains(&b'*') || bytes.contains(&b'?') {
        return true;
    }
    if let Some(lb) = bytes.iter().position(|&b| b == b'[')
        && bytes[lb + 1..].contains(&b']')
    {
        return true;
    }
    if let Some(lc) = bytes.iter().position(|&b| b == b'{')
        && let Some(rc_off) = bytes[lc + 1..].iter().position(|&b| b == b'}')
        && bytes[lc + 1..lc + 1 + rc_off].contains(&b',')
    {
        return true;
    }
    false
}

pub(crate) fn glob_static_dir_prefix(pat: &str) -> &str {
    let p = pat.trim_matches('/');
    let cut = p.find(['*', '?', '[', '{']).unwrap_or(p.len());
    let head = &p[..cut];
    match head.rfind('/') {
        Some(sl) => &head[..sl],
        None => "",
    }
}

fn expand_glob_braces(pat: &str, out: &mut Vec<String>, depth: u8) {
    if depth >= 3 || out.len() >= 16 {
        out.push(pat.to_string());
        return;
    }
    let bytes = pat.as_bytes();
    let Some(open_idx) = bytes.iter().position(|&b| b == b'{') else {
        out.push(pat.to_string());
        return;
    };
    let mut nest = 0i32;
    let mut close_idx = None;
    let mut has_top_comma = false;
    for (off, &b) in bytes[open_idx..].iter().enumerate() {
        match b {
            b'{' => nest += 1,
            b'}' => {
                nest -= 1;
                if nest == 0 {
                    close_idx = Some(open_idx + off);
                    break;
                }
            }
            b',' if nest == 1 => has_top_comma = true,
            _ => {}
        }
    }
    let Some(ci) = close_idx.filter(|_| has_top_comma) else {
        out.push(pat.to_string());
        return;
    };
    let (prefix, inner, suffix) = (&pat[..open_idx], &pat[open_idx + 1..ci], &pat[ci + 1..]);
    let mut part_start = 0usize;
    let mut sub_nest = 0i32;
    for (i, b) in inner.bytes().enumerate() {
        match b {
            b'{' => sub_nest += 1,
            b'}' => sub_nest -= 1,
            b',' if sub_nest == 0 => {
                let merged = format!("{prefix}{}{suffix}", &inner[part_start..i]);
                expand_glob_braces(&merged, out, depth + 1);
                part_start = i + 1;
            }
            _ => {}
        }
    }
    let merged = format!("{prefix}{}{suffix}", &inner[part_start..]);
    expand_glob_braces(&merged, out, depth + 1);
}

#[inline]
fn glob_byte_eq(a: u8, b: u8, ignore_case: bool) -> bool {
    if ignore_case { a.eq_ignore_ascii_case(&b) } else { a == b }
}

fn glob_char_class_matches(mut cls: &[u8], ch: u8, ignore_case: bool) -> bool {
    if cls.is_empty() {
        return false;
    }
    let negated = cls[0] == b'!' || cls[0] == b'^';
    if negated {
        cls = &cls[1..];
    }
    let c = if ignore_case { ch.to_ascii_lowercase() } else { ch };
    let mut matched = false;
    let mut i = 0usize;
    while i < cls.len() {
        if i + 2 < cls.len() && cls[i + 1] == b'-' {
            let mut lo = cls[i];
            let mut hi = cls[i + 2];
            if ignore_case {
                lo = lo.to_ascii_lowercase();
                hi = hi.to_ascii_lowercase();
            }
            if lo <= c && c <= hi {
                matched = true;
                break;
            }
            i += 3;
        } else {
            if glob_byte_eq(cls[i], ch, ignore_case) {
                matched = true;
                break;
            }
            i += 1;
        }
    }
    if negated { !matched } else { matched }
}

fn glob_match_single(pat: &[u8], text: &[u8], ignore_case: bool) -> bool {
    let (plen, tlen) = (pat.len(), text.len());
    if plen > 256 || tlen > 1024 {
        return false;
    }
    let stride = tlen + 1;
    let mut dp = vec![false; (plen + 1) * stride];
    dp[0] = true;
    for p in 0..plen {
        for t in 0..=tlen {
            if !dp[p * stride + t] {
                continue;
            }
            if pat[p..].starts_with(b"**/") {
                if t == 0 || text[t - 1] == b'/' {
                    dp[(p + 3) * stride + t] = true;
                }
                if t < tlen
                    && let Some(sl) = text[t..].iter().position(|&b| b == b'/')
                {
                    dp[p * stride + (t + sl + 1)] = true;
                }
            } else if &pat[p..] == b"/**" {
                if t < tlen && text[t] == b'/' {
                    dp[plen * stride + tlen] = true;
                }
            } else if pat[p..].starts_with(b"**") {
                dp[(p + 2) * stride + t] = true;
                if t < tlen {
                    dp[p * stride + (t + 1)] = true;
                }
            } else if pat[p] == b'*' {
                dp[(p + 1) * stride + t] = true;
                if t < tlen && text[t] != b'/' {
                    dp[p * stride + (t + 1)] = true;
                }
            } else if pat[p] == b'?' {
                if t < tlen && text[t] != b'/' {
                    dp[(p + 1) * stride + (t + 1)] = true;
                }
            } else if pat[p] == b'['
                && let Some(end_off) = pat[p + 1..].iter().position(|&b| b == b']')
            {
                let end_idx = p + 1 + end_off;
                if t < tlen
                    && text[t] != b'/'
                    && glob_char_class_matches(&pat[p + 1..end_idx], text[t], ignore_case)
                {
                    dp[(end_idx + 1) * stride + (t + 1)] = true;
                }
            } else if t < tlen && glob_byte_eq(pat[p], text[t], ignore_case) {
                dp[(p + 1) * stride + (t + 1)] = true;
            }
        }
    }
    dp[plen * stride + tlen]
}

pub(crate) fn glob_match_path(pat: &str, rel_path: &str, ignore_case: bool) -> bool {
    let clean = pat.trim_matches('/');
    if clean.is_empty() {
        return true;
    }
    let check_one = |g: &str| -> bool {
        let gb = g.as_bytes();
        if glob_match_single(gb, rel_path.as_bytes(), ignore_case) {
            return true;
        }
        if !g.contains('/') {
            let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
            if glob_match_single(gb, base.as_bytes(), ignore_case) {
                return true;
            }
        }
        false
    };
    if !clean.contains('{') {
        return check_one(clean);
    }
    let mut expanded = Vec::with_capacity(4);
    expand_glob_braces(clean, &mut expanded, 0);
    expanded.iter().any(|g| check_one(g.trim_matches('/')))
}

pub(crate) fn normalize_user_rel_path(
    ws_root: &Path,
    work_dir: Option<&Path>,
    raw: &str,
) -> (String, Option<String>) {
    if Path::new(raw).is_absolute() {
        let abs = Path::new(raw)
            .strip_prefix(ws_root)
            .ok()
            .map(Path::to_path_buf)
            .or_else(|| {
                std::fs::canonicalize(raw)
                    .ok()
                    .and_then(|c| c.strip_prefix(ws_root).ok().map(Path::to_path_buf))
            })
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| raw.replace('\\', "/"));
        return (abs, None);
    }
    let root_rel =
        strip_redundant_repo_prefix(ws_root, &raw.trim_start_matches("./").replace('\\', "/"));
    let wd_rel = work_dir.and_then(|wd| {
        if let Ok(canon) = std::fs::canonicalize(wd.join(raw))
            && let Ok(rel) = canon.strip_prefix(ws_root)
        {
            return Some(rel.to_string_lossy().replace('\\', "/"));
        }
        let canon_wd = std::fs::canonicalize(wd).ok()?;
        let sub_s = canon_wd.strip_prefix(ws_root).ok()?.to_string_lossy().replace('\\', "/");
        (!sub_s.is_empty()).then(|| format!("{}/{}", sub_s.trim_matches('/'), root_rel))
    });
    (root_rel, wd_rel)
}

fn wd_prefix_slash(ws_root: &Path, work_dir: Option<&Path>) -> Option<String> {
    let canon = std::fs::canonicalize(work_dir?).ok()?;
    let s = canon.strip_prefix(ws_root).ok()?.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim_matches('/');
    (!trimmed.is_empty()).then(|| format!("{trimmed}/"))
}

pub(crate) fn normalize_query_for_ws(
    ws_root: &Path,
    idx: &MappedIndex,
    work_dir: Option<&Path>,
    q: &str,
) -> String {
    if let Some((fpart, rhs)) = parse_slice_spec(q)
        && looks_like_file_path(fpart)
    {
        let is_dir_hint = fpart.ends_with('/') || fpart.ends_with('\\');
        let (norm, wd_cand) = normalize_user_rel_path(ws_root, work_dir, fpart);
        if let Some(ref wdc) = wd_cand {
            let wdc_clean = wdc.trim_matches('/');
            if !wdc_clean.is_empty() {
                if idx.find_exact_file_id(wdc_clean).ok().flatten().is_some() {
                    return format!("{wdc_clean}:{rhs}");
                }
                if let Ok(files) = idx.all_files() {
                    let pfx = format!("{wdc_clean}/");
                    if files
                        .iter()
                        .any(|df| idx.str_span(df.path).is_ok_and(|p| p.starts_with(&pfx)))
                    {
                        return format!("{wdc_clean}/:{rhs}");
                    }
                }
            } else if work_dir.is_some_and(|wd| wd.join(fpart).exists()) {
                return rhs.to_string();
            }
        }
        let norm_clean = norm.trim_matches('/');
        if norm_clean.is_empty() {
            return rhs.to_string();
        }
        if is_dir_hint
            && !norm_clean.contains('/')
            && Lang::from_path(Path::new(norm_clean)).is_none()
        {
            return format!("{norm_clean}/:{rhs}");
        }
        return format!("{norm_clean}:{rhs}");
    }
    q.to_string()
}

pub(crate) fn looks_like_file_path(s: &str) -> bool {
    s.contains('/') || s.contains('\\') || Lang::from_path(Path::new(s)).is_some()
}

fn has_file_ext_for_stacktrace(s: &str) -> bool {
    looks_like_file_path(s)
        || Path::new(s).extension().and_then(|e| e.to_str()).is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "cs" | "rb"
                    | "kt"
                    | "kts"
                    | "swift"
                    | "php"
                    | "lua"
                    | "scala"
                    | "zig"
                    | "toml"
                    | "yaml"
                    | "yml"
                    | "json"
                    | "md"
                    | "mdx"
                    | "sh"
                    | "bash"
            )
        })
}

pub(crate) fn resolve_query_file_ids(
    ws_root: &Path,
    idx: &MappedIndex,
    work_dir: Option<&Path>,
    raw: &str,
) -> Result<Vec<u32>, IndexCorruptError> {
    let (norm, wd_cand) = normalize_user_rel_path(ws_root, work_dir, raw);
    let norm_clean = norm.trim_matches('/');
    let wd_clean = wd_cand.as_deref().map(|s| s.trim_matches('/')).filter(|s| !s.is_empty());
    if let Some(wdc) = wd_clean
        && let Some(fid) = idx.find_exact_file_id(wdc)?
    {
        return Ok(vec![fid]);
    }
    if !norm_clean.is_empty()
        && let Some(fid) = idx.find_exact_file_id(norm_clean)?
    {
        return Ok(vec![fid]);
    }
    // Never fuzzy-hijack an explicit path that already exists on disk (e.g. gitignored `gen/config.py`)!
    let rh = sys::RootDirHandle::open(ws_root);
    if let Some(wdc) = wd_clean
        && !sys::is_invalid_rel_path(wdc)
        && rh.stat_rel_nofollow(wdc).is_ok_and(|m| m.is_reg && !m.is_symlink)
    {
        return Ok(Vec::new());
    }
    if !norm_clean.is_empty()
        && !sys::is_invalid_rel_path(norm_clean)
        && rh.stat_rel_nofollow(norm_clean).is_ok_and(|m| m.is_reg && !m.is_symlink)
    {
        return Ok(Vec::new());
    }
    if !looks_like_file_path(raw) {
        return Ok(Vec::new());
    }
    let wd_pfx = wd_prefix_slash(ws_root, work_dir);
    let (mut matched, mut fallback) = (Vec::new(), Vec::new());
    for (fid, df) in idx.all_files()?.iter().enumerate() {
        let rel = idx.str_span(df.path)?;
        if !norm_clean.is_empty() && rel_has_path_suffix(rel, norm_clean) {
            if wd_pfx.as_deref().is_some_and(|pfx| rel.starts_with(pfx)) {
                matched.push(fid as u32);
            } else {
                fallback.push(fid as u32);
            }
        }
    }
    if !matched.is_empty() || !fallback.is_empty() {
        return Ok(if matched.is_empty() { fallback } else { matched });
    }
    // Recover from `git diff` `a/...` / `b/...` prefixes and wrong-directory guesses on unique filenames!
    if let Some(diff_rel) = norm_clean.strip_prefix("a/").or_else(|| norm_clean.strip_prefix("b/"))
        && !diff_rel.is_empty()
    {
        if let Some(fid) = idx.find_exact_file_id(diff_rel)? {
            return Ok(vec![fid]);
        }
        for (fid, df) in idx.all_files()?.iter().enumerate() {
            if rel_has_path_suffix(idx.str_span(df.path)?, diff_rel) {
                matched.push(fid as u32);
            }
        }
        if !matched.is_empty() {
            return Ok(matched);
        }
    }
    if norm_clean.contains('/') && Lang::from_path_bytes(norm_clean.as_bytes()).is_some() {
        let segs: Vec<&str> = norm_clean.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 2 {
            let tail2 = format!("{}/{}", segs[segs.len() - 2], segs[segs.len() - 1]);
            for (fid, df) in idx.all_files()?.iter().enumerate() {
                if rel_has_path_suffix(idx.str_span(df.path)?, &tail2) {
                    matched.push(fid as u32);
                }
            }
            if !matched.is_empty() {
                return Ok(matched);
            }
        }
        if let Some(&base_name) = segs.last() {
            let mut base_hits = Vec::new();
            for (fid, df) in idx.all_files()?.iter().enumerate() {
                if rel_has_path_suffix(idx.str_span(df.path)?, base_name) {
                    base_hits.push(fid as u32);
                    if base_hits.len() > 1 {
                        break;
                    }
                }
            }
            if base_hits.len() == 1 {
                return Ok(base_hits);
            }
        }
    }
    // Recover leading/trailing `_` module filenames (`scientific.py` -> `src/_scientific.py`)!
    if let Some(req_file) = Path::new(norm_clean).file_name().and_then(|n| n.to_str())
        && let Some((req_stem, req_ext)) = req_file.rsplit_once('.')
    {
        let clean_stem = req_stem.trim_matches('_');
        if !clean_stem.is_empty() {
            let req_parent =
                Path::new(norm_clean).parent().and_then(|p| p.file_name()).and_then(|n| n.to_str());
            let (mut dir_pref_hits, mut any_stem_hits) = (Vec::new(), Vec::new());
            for (fid, df) in idx.all_files()?.iter().enumerate() {
                let rel = idx.str_span(df.path)?;
                let Some(cand_file) = Path::new(rel).file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Some((c_stem, c_ext)) = cand_file.rsplit_once('.') else {
                    continue;
                };
                if c_ext.eq_ignore_ascii_case(req_ext)
                    && c_stem.trim_matches('_').eq_ignore_ascii_case(clean_stem)
                {
                    if let Some(rp) = req_parent
                        && Path::new(rel)
                            .parent()
                            .and_then(|p| p.file_name())
                            .and_then(|n| n.to_str())
                            .is_some_and(|cp| cp.eq_ignore_ascii_case(rp))
                    {
                        dir_pref_hits.push(fid as u32);
                    }
                    any_stem_hits.push(fid as u32);
                }
            }
            if !dir_pref_hits.is_empty() {
                return Ok(dir_pref_hits);
            }
            if any_stem_hits.len() == 1 {
                return Ok(any_stem_hits);
            }
        }
    }
    // Directory prefix resolution (e.g. `src/scan`, `src/`, or `scan/` from inside `src/`).
    if Lang::from_path(Path::new(norm_clean)).is_none() {
        let mut dir_hits = Vec::new();
        if let Some(wdc) = wd_clean {
            let pfx = format!("{wdc}/");
            for (fid, df) in idx.all_files()?.iter().enumerate() {
                if idx.str_span(df.path)?.starts_with(&pfx) {
                    dir_hits.push(fid as u32);
                }
            }
            if !dir_hits.is_empty() {
                return Ok(dir_hits);
            }
        }
        if !norm_clean.is_empty() {
            for (fid, df) in idx.all_files()?.iter().enumerate() {
                if path_matches_filter(idx.str_span(df.path)?, norm_clean) {
                    dir_hits.push(fid as u32);
                }
            }
            return Ok(dir_hits);
        }
    }
    Ok(Vec::new())
}

fn seed_exported_syms_of_file(
    idx: &MappedIndex,
    fid: u32,
    seed_files: &mut Vec<u32>,
    seed_sym_names: &mut Vec<String>,
) -> Result<(), IndexCorruptError> {
    seed_files.push(fid);
    let df = idx.file(fid)?;
    for s in idx.file_syms(&df)? {
        if (s.flags & SYM_FLAG_EXPORTED) != 0 {
            let (sc, nm) = (idx.str_span(s.scope)?, idx.str_span(s.name)?);
            seed_sym_names.push(if sc.is_empty() { nm.to_string() } else { format!("{sc}::{nm}") });
        }
    }
    Ok(())
}

pub fn run_impact(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &ImpactOpts,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_impact_in_dir(ws, idx, opts, None, tty)
}

pub fn run_impact_in_dir(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &ImpactOpts,
    work_dir: Option<&Path>,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_impact_in_dir_budget(ws, idx, opts, work_dir, None, tty)
}

pub(crate) fn run_impact_in_dir_budget(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &ImpactOpts,
    work_dir: Option<&Path>,
    token_budget: Option<usize>,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    let mut seed_files: Vec<u32> = Vec::new();
    let mut seed_sym_names: Vec<String> = Vec::new();

    if opts.git_diff {
        for drel in &git_dirty_paths(ws) {
            if let Some(fid) = idx.find_exact_file_id(drel)? {
                seed_exported_syms_of_file(idx, fid, &mut seed_files, &mut seed_sym_names)?;
            }
        }
    }

    if let Some(raw_tgt) = &opts.target {
        let norm_tgt = normalize_query_for_ws(&ws.root, idx, work_dir, raw_tgt);
        let tgt = norm_tgt.as_str();
        let matched_fids = resolve_query_file_ids(&ws.root, idx, work_dir, tgt)?;
        if !matched_fids.is_empty() {
            for fid in matched_fids {
                seed_exported_syms_of_file(idx, fid, &mut seed_files, &mut seed_sym_names)?;
            }
        } else {
            let defs = find_ranked_defs(idx, tgt)?;
            if !defs.is_empty() {
                let has_real_def = defs.iter().any(|d| (d.sym.flags & SYM_FLAG_REEXPORT) == 0);
                for d in &defs {
                    if !has_real_def || (d.sym.flags & SYM_FLAG_REEXPORT) == 0 {
                        seed_files.push(d.sym.file_id);
                    }
                }
                let (_, q_opt, bname) = parse_qualified_or_path_query(tgt);
                let canon_name = strip_raw_ident(idx.str_span(defs[0].sym.name)?);
                let use_name = if canon_name.is_empty() { bname } else { canon_name };
                seed_sym_names.push(if let Some(q) = q_opt {
                    format!("{q}::{use_name}")
                } else {
                    use_name.to_string()
                });
            } else {
                let (_, q_opt, bname) = parse_qualified_or_path_query(tgt);
                if q_opt.is_none() {
                    let mut probe = Vec::new();
                    idx.lookup_refs_by_name(bname, &mut probe)?;
                    if !probe.is_empty() {
                        seed_sym_names.push(bname.to_string());
                    } else if !tgt.contains(':') {
                        let dir_fids =
                            resolve_query_file_ids(&ws.root, idx, work_dir, &format!("{tgt}/"))?;
                        for fid in dir_fids {
                            seed_exported_syms_of_file(
                                idx,
                                fid,
                                &mut seed_files,
                                &mut seed_sym_names,
                            )?;
                        }
                    }
                }
            }
        }
    }

    seed_files.sort_unstable();
    seed_files.dedup();
    seed_sym_names.sort_unstable();
    seed_sym_names.dedup();

    if seed_files.is_empty() && seed_sym_names.is_empty() {
        const EMPTY_JSON: &str =
            "{\"impacted_callers\":[],\"impacted_files\":[],\"reexports\":[],\"tests\":[]}\n";
        if opts.git_diff && opts.target.is_none() {
            let out = if opts.json {
                EMPTY_JSON.to_string()
            } else {
                "No uncommitted git changes found.\n".to_string()
            };
            return Ok((out, true));
        }
        return Ok((if opts.json { EMPTY_JSON.to_string() } else { String::new() }, false));
    }

    // 1. Transitive caller BFS up to `opts.max_depth` (scope-aware so `Foo::new` never fans into `Bar::new`!)
    let mut visited_syms: HashSet<(String, String)> = seed_sym_names
        .iter()
        .map(|s| {
            let (q, b) = split_qualified_query(s);
            (q.unwrap_or("").to_string(), b.to_string())
        })
        .collect();
    let mut sym_q: VecDeque<(String, String, usize)> =
        visited_syms.iter().map(|(sc, nm)| (sc.clone(), nm.clone(), 1)).collect();
    let mut caller_hits: Vec<(usize, String, u32, String, bool)> = Vec::new();
    let mut reexport_hits: Vec<(String, u32, String)> = Vec::new();
    let mut reexport_files: Vec<(u32, usize)> = Vec::new();
    let mut sym_lookup_cache: HashMap<String, (Vec<u32>, Vec<String>)> = HashMap::new();
    let mut def_ids = Vec::with_capacity(8);

    while let Some((req_scope, sym_name, depth)) = sym_q.pop_front() {
        if depth > opts.max_depth {
            continue;
        }
        if !sym_lookup_cache.contains_key(&sym_name) {
            let mut rids = Vec::with_capacity(32);
            idx.lookup_refs_by_name(&sym_name, &mut rids)?;
            def_ids.clear();
            idx.lookup_syms_by_name(&sym_name, &mut def_ids)?;
            let mut scs: Vec<String> = Vec::with_capacity(def_ids.len());
            for &dsid in &def_ids {
                let ds = idx.sym(dsid)?;
                if (ds.flags & SYM_FLAG_PROTOTYPE) == 0 {
                    let dsc = idx.str_span(ds.scope)?;
                    if !scs.iter().any(|x| x == dsc) {
                        scs.push(dsc.to_string());
                    }
                }
            }
            sym_lookup_cache.insert(sym_name.clone(), (rids, scs));
        }
        let (rids, known_scopes) = sym_lookup_cache.get(&sym_name).unwrap();
        let has_other_scope = !req_scope.is_empty() && known_scopes.iter().any(|s| s != &req_scope);
        let is_ambiguous_method = !req_scope.is_empty()
            && (has_other_scope
                || matches!(sym_name.as_str(), "new" | "default" | "from" | "into" | "clone"));
        for &rid in rids {
            let r = idx.rref(rid)?;
            let r_qual = idx.str_span(r.qualifier())?;
            if !req_scope.is_empty() {
                if matches!(r.ref_kind(), RefKind::Call | RefKind::TypeRef)
                    && is_conflicting_call_qualifier(
                        &sym_name,
                        &req_scope,
                        r_qual,
                        r.flags(),
                        known_scopes,
                    )
                {
                    continue;
                }
                if r_qual.is_empty() && is_ambiguous_method {
                    let same_scope = r.enclosing_sym != u32::MAX
                        && idx.str_span(idx.sym(r.enclosing_sym)?.scope)? == req_scope;
                    if !same_scope {
                        continue;
                    }
                }
            }
            let f = idx.file(r.file_id)?;
            let path = idx.str_span(f.path)?.to_string();
            if r.ref_kind() == RefKind::ReExport {
                reexport_hits.push((path, r.line(), sym_name.clone()));
                reexport_files.push((r.file_id, depth));
                continue;
            }
            let is_test = (r.flags() & REF_FLAG_TEST) != 0 || (f.flags & FILE_FLAG_TEST) != 0;
            let (enc_scope, enc_name, disp_enc) = if r.enclosing_sym != u32::MAX {
                let es = idx.sym(r.enclosing_sym)?;
                let sc = idx.str_span(es.scope)?.to_string();
                let nm = idx.str_span(es.name)?.to_string();
                let d = if sc.is_empty() { nm.clone() } else { format!("{sc}.{nm}") };
                (sc, nm, d)
            } else {
                (String::new(), "<module>".to_string(), "<module>".to_string())
            };
            caller_hits.push((depth, path, r.line(), disp_enc, is_test));
            if !is_test
                && enc_name != "<module>"
                && depth < opts.max_depth
                && visited_syms.insert((enc_scope.clone(), enc_name.clone()))
            {
                sym_q.push_back((enc_scope, enc_name, depth + 1));
            }
        }
    }

    // 2. Transitive reverse-importer file BFS up to `opts.max_depth` via O(log E) binary search
    let mut file_depth: HashMap<u32, usize> = HashMap::new();
    let mut fq: VecDeque<(u32, usize)> = VecDeque::new();
    for &sf in &seed_files {
        file_depth.insert(sf, 0);
        fq.push_back((sf, 0));
    }
    for &(rfid, re_d) in &reexport_files {
        if file_depth.get(&rfid).is_none_or(|&prev_d| re_d < prev_d) {
            file_depth.insert(rfid, re_d);
            if re_d < opts.max_depth {
                fq.push_back((rfid, re_d));
            }
        }
    }
    while let Some((fid, d)) = fq.pop_front() {
        if d >= opts.max_depth || file_depth.get(&fid).is_some_and(|&cur_d| d > cur_d) {
            continue;
        }
        let next_d = d + 1;
        for edge in idx.reverse_importers_of(fid)? {
            if file_depth.get(&edge.from_file).is_none_or(|&prev_d| next_d < prev_d) {
                file_depth.insert(edge.from_file, next_d);
                fq.push_back((edge.from_file, next_d));
            }
        }
    }

    let mut prod_file_depth: HashMap<String, usize> = HashMap::new();
    let mut test_files: HashSet<String> = HashSet::new();
    for (&fid, &d) in &file_depth {
        if d == 0 {
            continue;
        }
        let df = idx.file(fid)?;
        let p = idx.str_span(df.path)?;
        if (df.flags & FILE_FLAG_TEST) != 0 {
            test_files.insert(p.to_string());
        } else {
            prod_file_depth
                .entry(p.to_string())
                .and_modify(|prev| *prev = (*prev).min(d))
                .or_insert(d);
        }
    }
    let seed_paths: HashSet<String> = seed_files
        .iter()
        .filter_map(|&sf| idx.file(sf).ok().and_then(|df| idx.str_span(df.path).ok()))
        .map(str::to_string)
        .collect();
    for (hop, p, _, _, is_test) in &caller_hits {
        if *is_test {
            test_files.insert(p.clone());
        } else if !seed_paths.contains(p.as_str()) {
            let eff_hop = (*hop).max(1);
            prod_file_depth
                .entry(p.clone())
                .and_modify(|prev| *prev = (*prev).min(eff_hop))
                .or_insert(eff_hop);
        }
    }
    let mut prod_files: Vec<(usize, String)> =
        prod_file_depth.into_iter().map(|(p, d)| (d, p)).collect();
    prod_files.sort_unstable();
    let mut sorted_tests: Vec<String> = test_files.into_iter().collect();
    sorted_tests.sort_unstable();

    caller_hits.sort_unstable_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.0.cmp(&b.0))
    });
    caller_hits.dedup_by(|a, b| a.1 == b.1 && a.2 == b.2 && a.3 == b.3);
    caller_hits.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2))
    });
    reexport_hits.sort_unstable();
    reexport_hits.dedup();
    caller_hits.retain(|c| !c.4);

    let mut omitted_impact = 0usize;
    if let Some(b) = token_budget {
        let mut rem_items = if b == 0 { 0usize } else { (b / 10).max(1) };
        let take_cap = |len: usize, rem: &mut usize| -> usize {
            let n = len.min(*rem);
            *rem -= n;
            n
        };
        let total_before =
            caller_hits.len() + reexport_hits.len() + prod_files.len() + sorted_tests.len();
        let nc = take_cap(caller_hits.len(), &mut rem_items);
        caller_hits.truncate(nc);
        let nr = take_cap(reexport_hits.len(), &mut rem_items);
        reexport_hits.truncate(nr);
        let nf = take_cap(prod_files.len(), &mut rem_items);
        prod_files.truncate(nf);
        let nt = take_cap(sorted_tests.len(), &mut rem_items);
        sorted_tests.truncate(nt);
        omitted_impact = total_before.saturating_sub(nc + nr + nf + nt);
    }

    if opts.json {
        let mut out = String::with_capacity(512);
        out.push_str("{\"impacted_callers\":[");
        for (i, (hop, p, ln, fn_n, _)) in caller_hits.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            jput!(
                &mut out,
                ["{{\"hop\":{hop},\"path\":"],
                (p),
                [",\"line\":{ln},\"symbol\":"],
                (fn_n),
                "}"
            );
        }
        out.push_str("],\"impacted_files\":[");
        for (i, (hop, p)) in prod_files.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            jput!(&mut out, ["{{\"hop\":{hop},\"path\":"], (p), "}");
        }
        out.push_str("],\"reexports\":[");
        for (i, (p, ln, sym)) in reexport_hits.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            jput!(&mut out, "{\"path\":", (p), [",\"line\":{ln},\"symbol\":"], (sym), "}");
        }
        out.push_str("],\"tests\":[");
        for (i, tp) in sorted_tests.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, tp);
        }
        out.push_str("]}\n");
        return Ok((out, true));
    }

    let mut out = String::with_capacity(512);
    if !caller_hits.is_empty() {
        let _ = writeln!(out, "Transitive Callers ({}):", caller_hits.len());
        for (hop, p, ln, fn_n, _) in &caller_hits {
            let _ = writeln!(out, "  [hop {hop}] {}:{ln}\t{}", disp(p, tty), disp(fn_n, tty));
        }
    }
    if !reexport_hits.is_empty() {
        let _ = writeln!(out, "Affected Re-exports ({}):", reexport_hits.len());
        for (p, ln, sym) in &reexport_hits {
            let _ = writeln!(out, "  {}:{ln}\texports {}", disp(p, tty), disp(sym, tty));
        }
    }
    if !prod_files.is_empty() {
        let _ = writeln!(out, "Downstream Dependent Files ({}):", prod_files.len());
        for (hop, p) in &prod_files {
            let _ = writeln!(out, "  [hop {hop}] {}", disp(p, tty));
        }
    }
    if !sorted_tests.is_empty() {
        let _ = writeln!(out, "Downstream Tests ({}):", sorted_tests.len());
        for tp in &sorted_tests {
            let _ = writeln!(out, "  {}", disp(tp, tty));
        }
    }
    if omitted_impact > 0 {
        let _ = writeln!(out, "  ... {omitted_impact} more impact entries omitted (--budget)");
    }
    if out.is_empty() {
        out.push_str("No downstream callers or importers found (leaf target).\n");
    }
    Ok((out, true))
}

// ==================== 5. SLICE ====================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SliceLineSel {
    Single(u32),
    Range(u32, u32),
    ZeroInvalid,
}

#[inline]
fn strip_line_prefix(s: &str) -> &str {
    if s.starts_with(['L', 'l']) && s.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
        &s[1..]
    } else {
        s
    }
}

#[inline]
fn parse_line_endpoint_ignoring_col(s: &str) -> Option<u32> {
    let t = strip_line_prefix(s.trim());
    if let Ok(n) = t.parse::<u32>() {
        return Some(n);
    }
    let (ln_s, col_s) = t.split_once(':')?;
    let ln = strip_line_prefix(ln_s).parse::<u32>().ok()?;
    let _col = col_s.parse::<u32>().ok()?;
    Some(ln)
}

pub(crate) fn parse_line_selector(sel: &str) -> Option<SliceLineSel> {
    parse_line_selector_ext(sel, false)
}

pub(crate) fn parse_line_selector_ext(
    sel: &str,
    colon_pair_is_range: bool,
) -> Option<SliceLineSel> {
    let t = sel.trim().trim_end_matches(':');
    if let Ok(n) = strip_line_prefix(t).parse::<u32>() {
        return Some(if n == 0 { SliceLineSel::ZeroInvalid } else { SliceLineSel::Single(n) });
    }
    if let Some((a, b)) = t
        .split_once("..=")
        .or_else(|| t.split_once(".."))
        .or_else(|| t.split_once('-'))
        .or_else(|| t.split_once(','))
        && let (Some(la), Some(lb)) =
            (parse_line_endpoint_ignoring_col(a), parse_line_endpoint_ignoring_col(b))
    {
        return Some(if la == 0 || lb == 0 {
            SliceLineSel::ZeroInvalid
        } else {
            SliceLineSel::Range(la, lb.max(la))
        });
    }
    if let Some((a, b)) = t.split_once('+')
        && let (Ok(la), Ok(cnt)) =
            (strip_line_prefix(a).parse::<u32>(), strip_line_prefix(b).parse::<u32>())
    {
        return Some(if la == 0 {
            SliceLineSel::ZeroInvalid
        } else {
            SliceLineSel::Range(la, la.saturating_add(cnt))
        });
    }
    if let Some((a, b)) = t.split_once(':') {
        let b_head = b.split(':').next().unwrap_or(b);
        if let (Ok(la), Ok(lb)) =
            (strip_line_prefix(a).parse::<u32>(), strip_line_prefix(b_head).parse::<u32>())
        {
            return Some(if la == 0 {
                SliceLineSel::ZeroInvalid
            } else if colon_pair_is_range || b_head.starts_with(['L', 'l']) {
                // `<citing_code>` `start:end:file` or explicit `file:L12:L40`
                if lb == 0 {
                    SliceLineSel::ZeroInvalid
                } else {
                    SliceLineSel::Range(la, lb.max(la))
                }
            } else {
                // Compiler / ripgrep / LSP `file:line:col` (`src/a.rs:12:40` -> line 12!)
                let _ = lb;
                SliceLineSel::Single(la)
            });
        }
    }
    None
}

fn is_citing_code_range_spec(spec: &str) -> bool {
    if let Some(c1) = spec.find(':') {
        let file_part = &spec[..c1];
        let sel = spec[c1 + 1..].trim_start_matches(':');
        if strip_line_prefix(file_part).parse::<u32>().is_ok()
            && let Some(c2) = sel.find(':')
        {
            let mid = &sel[..c2];
            let tail_file = &sel[c2 + 1..];
            return strip_line_prefix(mid).parse::<u32>().is_ok()
                && looks_like_file_path(tail_file);
        }
    }
    false
}

pub fn parse_slice_spec(spec: &str) -> Option<(&str, &str)> {
    // Split at the FIRST `:` after any Windows drive prefix (`C:\foo\bar.rs:Sym`), so
    // `src/lib.rs:Type::method` and `src/lib.rs::Type::method` preserve `Type::method` intact!
    // Also supports GitHub/editor `file#L10-L20`, `<citing_code>` `start:end:file`, and `file(42,10)`.
    let b = spec.as_bytes();
    let start = if b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && matches!(b[2], b'/' | b'\\')
    {
        3
    } else {
        0
    };
    if let Some(rel_colon) = spec[start..].find(':') {
        let colon_pos = start + rel_colon;
        let file_part = &spec[..colon_pos];
        let sel = spec[colon_pos + 1..].trim_start_matches(':');
        // Support `<citing_code>` `startLine:endLine:filepath` & `line:filepath` syntax!
        if start == 0 && strip_line_prefix(file_part).parse::<u32>().is_ok() {
            if let Some(c2) = sel.find(':') {
                let mid = &sel[..c2];
                let tail_file = &sel[c2 + 1..];
                if strip_line_prefix(mid).parse::<u32>().is_ok() && looks_like_file_path(tail_file)
                {
                    let rng_end = colon_pos + 1 + c2;
                    return Some((tail_file, &spec[..rng_end]));
                }
            }
            if looks_like_file_path(sel) {
                return Some((sel, file_part));
            }
        }
        return (!file_part.is_empty() && !sel.is_empty()).then_some((file_part, sel));
    }
    // Support `path/to/file.py(42)` and `path/to/file.cs(42,10)` stack-trace / MSBuild selectors!
    if spec.ends_with(')')
        && let Some(lp) = spec.rfind('(')
        && lp > start
    {
        let file_part = &spec[..lp];
        let inner = &spec[lp + 1..spec.len() - 1];
        let line_tok = inner.split(',').next().unwrap_or(inner).trim();
        if has_file_ext_for_stacktrace(file_part)
            && strip_line_prefix(line_tok).parse::<u32>().is_ok()
        {
            return Some((file_part, line_tok));
        }
    }
    let last_sep_end = spec[start..].rfind(['/', '\\']).map_or(start, |p| start + p + 1);
    let hash_pos = spec.rfind('#')?;
    if hash_pos <= last_sep_end {
        return None;
    }
    let file_part = &spec[..hash_pos];
    let sel = &spec[hash_pos + 1..];
    if file_part.is_empty()
        || sel.is_empty()
        || file_part == "r"
        || (!looks_like_file_path(file_part)
            && !file_part.contains('.')
            && parse_line_selector(sel).is_none())
    {
        return None;
    }
    Some((file_part, sel))
}

fn slice_miss(json: bool, kind: SliceMissKind) -> (String, bool, Option<SliceMissKind>) {
    (if json { "{\"found\":false}\n".to_string() } else { String::new() }, false, Some(kind))
}

pub(super) fn resolve_existing_rel_path(
    ws_root: &Path,
    rh: &sys::RootDirHandle,
    work_dir: Option<&Path>,
    raw: &str,
) -> Option<String> {
    let (norm, wd_cand) = normalize_user_rel_path(ws_root, work_dir, raw);
    if let Some(wdc) = wd_cand
        && !wdc.is_empty()
        && !sys::is_invalid_rel_path(&wdc)
        && rh.stat_rel_nofollow(&wdc).is_ok_and(|m| m.is_reg && !m.is_symlink)
    {
        return Some(wdc);
    }
    if !norm.is_empty()
        && !sys::is_invalid_rel_path(&norm)
        && rh.stat_rel_nofollow(&norm).is_ok_and(|m| m.is_reg && !m.is_symlink)
    {
        return Some(norm);
    }
    None
}

pub(super) fn resolve_existing_dir_rel_path(
    ws_root: &Path,
    rh: &sys::RootDirHandle,
    work_dir: Option<&Path>,
    raw: &str,
) -> Option<String> {
    let (norm, wd_cand) = normalize_user_rel_path(ws_root, work_dir, raw);
    for cand in [wd_cand.as_deref(), Some(norm.as_str())] {
        let Some(c) = cand.map(|s| s.trim_matches('/')).filter(|s| !s.is_empty()) else { continue };
        if !sys::is_invalid_rel_path(c)
            && rh.stat_rel_nofollow(c).is_ok_and(|m| m.is_dir && !m.is_symlink)
        {
            return Some(c.to_string());
        }
    }
    None
}

fn find_best_sym_across_fids(
    idx: &MappedIndex,
    fids: &[u32],
    selector: &str,
    exact_case: bool,
) -> Result<Option<(u32, usize)>, IndexCorruptError> {
    let (q_scope, q_name) = split_qualified_query(selector);
    let mut best: Option<(u32, usize, i32)> = None;
    for &fid in fids {
        let df = idx.file(fid)?;
        let rel_path = idx.str_span(df.path)?;
        let syms = idx.file_syms(&df)?;
        for (si, s) in syms.iter().enumerate() {
            let s_name = strip_raw_ident(idx.str_span(s.name)?);
            let name_ok =
                if exact_case { s_name == q_name } else { s_name.eq_ignore_ascii_case(q_name) };
            if !name_ok {
                continue;
            }
            let mut scope_bonus = 0i32;
            if let Some(qs) = q_scope {
                let sc = strip_raw_ident(idx.str_span(s.scope)?);
                if sc == qs {
                    scope_bonus = 1000;
                } else if sc.eq_ignore_ascii_case(qs)
                    || (sc.is_empty() && path_seg_match(rel_path, qs))
                {
                    scope_bonus = 400;
                } else {
                    continue;
                }
            }
            let mut score = s.rank_score as i32 + scope_bonus;
            if (s.flags & SYM_FLAG_PROTOTYPE) == 0 {
                score += 10_000;
            }
            if (s.flags & SYM_FLAG_REEXPORT) == 0 {
                score += 5_000;
            }
            if (s.flags & SYM_FLAG_TEST) == 0 {
                score += 250;
            }
            if best.is_none_or(|(_, _, bs)| score > bs) {
                best = Some((fid, si, score));
            }
        }
    }
    Ok(best.map(|(fid, si, _)| (fid, si)))
}

pub fn run_slice(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    spec: &str,
    json: bool,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_slice_in_dir(ws, idx, spec, None, json, tty)
}

pub fn run_slice_in_dir(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    spec: &str,
    work_dir: Option<&Path>,
    json: bool,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_slice_in_dir_padded(ws, idx, spec, work_dir, 0, 0, json, tty)
}

fn file_references_sym(
    idx: &MappedIndex,
    fids: &[u32],
    selector: &str,
) -> Result<bool, IndexCorruptError> {
    let (_, q_name) = split_qualified_query(selector);
    if q_name.is_empty() {
        return Ok(false);
    }
    for &fid in fids {
        let df = idx.file(fid)?;
        for r in idx.file_refs(&df)? {
            if strip_raw_ident(idx.str_span(r.name())?) == q_name {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Checks whether any file in `fids` directly imports `def_fid` (or imports a 1-hop barrel file
/// that re-exports `def_fid`), so `zmap slice routes.py:InvoiceRequest` resolves even when
/// `InvoiceRequest` is only imported at the top of `routes.py`!
fn file_imports_def_file(
    idx: &MappedIndex,
    fids: &[u32],
    def_fid: u32,
) -> Result<bool, IndexCorruptError> {
    let edges = idx.reverse_importers_of(def_fid)?;
    if edges.iter().any(|e| fids.contains(&e.from_file)) {
        return Ok(true);
    }
    if edges.len() <= 32 {
        for e in edges {
            let hop2 = idx.reverse_importers_of(e.from_file)?;
            if hop2.iter().any(|e2| fids.contains(&e2.from_file)) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(super) fn norm_ident_alnum_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b.to_ascii_lowercase() as char);
        }
    }
    out
}

pub(super) fn split_ident_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let is_upper = b.is_ascii_uppercase();
        let prev_lower_or_digit =
            i > 0 && (bytes[i - 1].is_ascii_lowercase() || bytes[i - 1].is_ascii_digit());
        let next_lower = bytes.get(i + 1).is_some_and(|nb| nb.is_ascii_lowercase());
        if is_upper && !cur.is_empty() && (prev_lower_or_digit || (cur.len() > 1 && next_lower)) {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(b.to_ascii_lowercase() as char);
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn ident_word_subseq_score(sym_name: &str, q_words: &[String], norm_q: &str) -> Option<i32> {
    if norm_q.len() < 4 || q_words.is_empty() {
        return None;
    }
    let norm_s = norm_ident_alnum_lower(sym_name);
    if norm_s.is_empty() {
        return None;
    }
    if norm_s.contains(norm_q) {
        let mut bonus = 600i32;
        if norm_s.starts_with(norm_q) || norm_s.ends_with(norm_q) {
            bonus += 300;
        }
        let len_pen = (norm_s.len().saturating_sub(norm_q.len()) as i32).min(60) * 5;
        return Some(bonus - len_pen);
    }
    if q_words.len() >= 2 {
        let s_words = split_ident_words(sym_name);
        let mut si = 0usize;
        for qw in q_words {
            while si < s_words.len() && !s_words[si].contains(qw.as_str()) {
                si += 1;
            }
            if si == s_words.len() {
                return None;
            }
            si += 1;
        }
        let extra = s_words.len().saturating_sub(q_words.len()) as i32;
        return Some(400 - extra.min(20) * 10);
    }
    None
}

fn is_common_noise_keyword(s: &str) -> bool {
    matches!(
        s,
        "fn" | "def"
            | "let"
            | "var"
            | "pub"
            | "for"
            | "while"
            | "return"
            | "true"
            | "false"
            | "null"
            | "none"
            | "None"
            | "True"
            | "False"
            | "self"
            | "Self"
            | "this"
            | "super"
            | "import"
            | "from"
            | "use"
            | "mod"
            | "impl"
            | "struct"
            | "class"
            | "enum"
            | "type"
            | "const"
            | "static"
            | "async"
            | "await"
            | "match"
            | "case"
            | "else"
            | "elif"
    )
}

fn line_slice_utf8<'a>(src_buf: &'a [u8], line_offs: &[u32], ln: u32) -> &'a str {
    let idx = (ln.saturating_sub(1)) as usize;
    let Some(&bs_u32) = line_offs.get(idx) else {
        return "";
    };
    let bs = bs_u32 as usize;
    let be = line_offs.get(idx + 1).map_or(src_buf.len(), |&o| o as usize);
    std::str::from_utf8(src_buf.get(bs..be).unwrap_or(&[]))
        .unwrap_or("")
        .trim_end_matches(['\r', '\n'])
}

fn leading_indent_cols(line: &str) -> usize {
    let mut cols = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => cols += 1,
            b'\t' => cols += 4,
            _ => break,
        }
    }
    cols
}

fn strip_decl_modifiers(mut s: &str) -> &str {
    loop {
        let t = s.trim_start();
        if let Some(after_pub) = t.strip_prefix("pub(")
            && let Some(rp) = after_pub.find(')')
        {
            s = &after_pub[rp + 1..];
            continue;
        }
        if let Some(rest) = t.strip_prefix("module.exports.").or_else(|| t.strip_prefix("exports."))
        {
            return rest.trim_start();
        }
        let mut matched = false;
        for kw in [
            "export",
            "default",
            "pub",
            "public",
            "private",
            "protected",
            "internal",
            "async",
            "static",
            "const",
            "let",
            "var",
            "val",
            "local",
            "final",
            "readonly",
            "def",
            "fn",
            "func",
            "function",
            "class",
            "struct",
            "enum",
            "interface",
            "type",
            "model",
            "message",
            "service",
            "rpc",
            "table",
            "view",
            "create",
            "or",
            "replace",
            "procedure",
            "macro_rules!",
        ] {
            if let Some(rest) = t.strip_prefix(kw)
                && rest.as_bytes().first().is_some_and(|b| b.is_ascii_whitespace())
            {
                s = rest;
                matched = true;
                break;
            }
        }
        if !matched {
            return t;
        }
    }
}

fn line_declares_ident(trimmed: &str, target: &str, exact_case: bool) -> Option<bool> {
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with('#')
        || trimmed.starts_with("--")
    {
        return None;
    }
    // TOML / INI section header `[target]` or `[tool.target]`
    if trimmed.starts_with('[') && trimmed.ends_with(']') && !trimmed.starts_with("[[") {
        let inner = trimmed[1..trimmed.len() - 1].trim();
        let last_seg = inner.rsplit('.').next().unwrap_or(inner).trim_matches(['"', '\'']);
        let ok = if exact_case {
            last_seg == target
        } else {
            last_seg.trim_matches('_').eq_ignore_ascii_case(target.trim_matches('_'))
        };
        if ok {
            return Some(true);
        }
    }
    let body = strip_decl_modifiers(trimmed);
    let unquoted = body.strip_prefix(['"', '\'']).unwrap_or(body);
    let ident_len = unquoted.bytes().take_while(|&b| is_ident_byte(b) || b == b'-').count();
    if ident_len == 0 {
        return None;
    }
    let ident = &unquoted[..ident_len];
    let ok = if exact_case {
        ident == target
    } else {
        ident.trim_matches('_').eq_ignore_ascii_case(target.trim_matches('_'))
    };
    if !ok {
        return None;
    }
    let mut rest = &unquoted[ident_len..];
    if body.starts_with(['"', '\'']) {
        rest = rest.strip_prefix(['"', '\''])?;
    }
    let rest = rest.trim_start();
    if rest.starts_with('<')
        && let Some(gt) = rest.find('>')
    {
        let after_gen = rest[gt + 1..].trim_start();
        if after_gen.starts_with(['(', '{', '=']) {
            return Some(false);
        }
    }
    if rest.starts_with('(')
        || rest.starts_with("{")
        || rest.starts_with("!(")
        || rest.starts_with("!{")
        || rest.starts_with("![")
        || rest.starts_with(":=")
        || (rest.starts_with('=') && !rest.starts_with("=="))
        || rest.starts_with(':')
    {
        return Some(false);
    }
    None
}

fn scan_syntactic_decl_end(
    src_buf: &[u8],
    line_offs: &[u32],
    decl_ln: u32,
    actual_lines: u32,
    is_toml_section: bool,
) -> (u32, u32) {
    let max_ln = decl_ln.saturating_add(120).min(actual_lines);
    if is_toml_section {
        let mut end_ln = decl_ln;
        for ln in (decl_ln + 1)..=max_ln {
            let t = line_slice_utf8(src_buf, line_offs, ln).trim();
            if t.starts_with('[') && t.ends_with(']') {
                break;
            }
            if !t.is_empty() {
                end_ln = ln;
            }
        }
        return (decl_ln, end_ln.max(decl_ln));
    }

    let first_raw = line_slice_utf8(src_buf, line_offs, decl_ln);
    let base_indent = leading_indent_cols(first_raw);
    let mut bracket_depth = 0i32;
    let mut in_triple: Option<u8> = None;
    let mut sig_end_ln = decl_ln;

    for ln in decl_ln..=max_ln {
        let raw = line_slice_utf8(src_buf, line_offs, ln);
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        let mut in_single: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(tq) = in_triple {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if tq == b'`' && b == b'`' {
                    in_triple = None;
                    i += 1;
                    continue;
                }
                if i + 2 < bytes.len() && bytes[i] == tq && bytes[i + 1] == tq && bytes[i + 2] == tq
                {
                    in_triple = None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if let Some(sq) = in_single {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == sq {
                    in_single = None;
                }
                i += 1;
                continue;
            }
            if b == b'#' || (b == b'/' && bytes.get(i + 1) == Some(&b'/')) {
                break;
            }
            if (b == b'"' || b == b'\'')
                && i + 2 < bytes.len()
                && bytes[i + 1] == b
                && bytes[i + 2] == b
            {
                in_triple = Some(b);
                i += 3;
                continue;
            }
            if b == b'`' {
                in_triple = Some(b'`');
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_single = Some(b);
                i += 1;
                continue;
            }
            match b {
                b'(' | b'[' | b'{' => bracket_depth += 1,
                b')' | b']' | b'}' => bracket_depth = (bracket_depth - 1).max(0),
                _ => {}
            }
            i += 1;
        }
        sig_end_ln = ln;
        if in_triple.is_none() && bracket_depth == 0 {
            break;
        }
    }

    let sig_end_raw = line_slice_utf8(src_buf, line_offs, sig_end_ln);
    let code_head = sig_end_raw
        .split("//")
        .next()
        .unwrap_or(sig_end_raw)
        .split('#')
        .next()
        .unwrap_or("")
        .trim_end();
    if code_head.ends_with(':') {
        let mut block_end = sig_end_ln;
        for ln in (sig_end_ln + 1)..=max_ln {
            let raw = line_slice_utf8(src_buf, line_offs, ln);
            let t = raw.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
                continue;
            }
            if leading_indent_cols(raw) > base_indent {
                block_end = ln;
            } else {
                break;
            }
        }
        if block_end > sig_end_ln {
            return (decl_ln, block_end);
        }
    }

    if sig_end_ln > decl_ln {
        (decl_ln, sig_end_ln)
    } else {
        (decl_ln.saturating_sub(2).max(1), decl_ln.saturating_add(14).min(actual_lines))
    }
}

pub(super) fn find_top_level_unindexed_decl(
    src_buf: &[u8],
    line_offs: &[u32],
    actual_lines: u32,
    q_name: &str,
) -> Option<(u32, u32, String)> {
    if q_name.is_empty() || src_buf.is_empty() || line_offs.is_empty() {
        return None;
    }
    for ln in 1..=actual_lines {
        let raw = line_slice_utf8(src_buf, line_offs, ln);
        if leading_indent_cols(raw) != 0 {
            continue;
        }
        let trimmed = raw.trim();
        if let Some(is_toml_sec) = line_declares_ident(trimmed, q_name, true) {
            let (s_ln, e_ln) =
                scan_syntactic_decl_end(src_buf, line_offs, ln, actual_lines, is_toml_sec);
            return Some((ln, e_ln.max(s_ln).max(ln), trimmed.to_string()));
        }
    }
    None
}

fn find_unindexed_decl_or_ident_span(
    src_buf: &[u8],
    q_name: &str,
    allow_ident_occurrence: bool,
) -> Option<(u32, u32, u32, bool)> {
    if q_name.is_empty() || src_buf.is_empty() {
        return None;
    }
    let mut line_offs = Vec::new();
    build_line_offsets(src_buf, active_tier(), &mut line_offs);
    if line_offs.is_empty() {
        return None;
    }
    let actual_lines = if src_buf.ends_with(b"\n") && line_offs.len() > 1 {
        (line_offs.len() - 1) as u32
    } else {
        line_offs.len() as u32
    };
    for exact in [true, false] {
        if !exact && q_name.trim_matches('_').len() < 3 {
            break;
        }
        for ln in 1..=actual_lines {
            let trimmed = line_slice_utf8(src_buf, &line_offs, ln).trim();
            if let Some(is_toml_sec) = line_declares_ident(trimmed, q_name, exact) {
                let (s_ln, e_ln) =
                    scan_syntactic_decl_end(src_buf, &line_offs, ln, actual_lines, is_toml_sec);
                return Some((s_ln, e_ln, ln, true));
            }
        }
    }
    if allow_ident_occurrence && q_name.len() >= 3 && !is_common_noise_keyword(q_name) {
        let qb = q_name.as_bytes();
        for ln in 1..=actual_lines {
            let raw = line_slice_utf8(src_buf, &line_offs, ln).trim();
            if raw.is_empty()
                || raw.starts_with("//")
                || raw.starts_with("/*")
                || raw.starts_with('*')
                || raw.starts_with('#')
            {
                continue;
            }
            let sb = raw.as_bytes();
            let mut pos = 0usize;
            while pos + qb.len() <= sb.len() {
                if &sb[pos..pos + qb.len()] == qb {
                    let left_ok = pos == 0 || !is_ident_byte(sb[pos - 1]);
                    let right_ok = pos + qb.len() == sb.len() || !is_ident_byte(sb[pos + qb.len()]);
                    if left_ok && right_ok {
                        return Some((
                            ln.saturating_sub(6).max(1),
                            ln.saturating_add(20).min(actual_lines),
                            ln,
                            false,
                        ));
                    }
                }
                pos += 1;
            }
        }
    }
    None
}

/// Scans an existing non-indexed (e.g. gitignored, generated, or config) workspace file on the fly
/// in `<0.1 ms` so `zmap slice scratch_eval.py:run_trial` and `zmap slice Cargo.toml:dependencies`
/// resolve exact spans!
fn try_slice_non_indexed_symbol(
    rh: &sys::RootDirHandle,
    rel_path: &str,
    selector: &str,
) -> Option<(u32, u32)> {
    let (q_scope, q_name) = split_qualified_query(selector);
    if q_name.is_empty() {
        return None;
    }
    let mut src_buf = Vec::new();
    if rh.read_rel_bounded_into(rel_path, MAX_SOURCE_FILE_BYTES, &mut src_buf).is_err()
        || src_buf.is_empty()
        || src_buf[..src_buf.len().min(8192)].contains(&0)
    {
        return None;
    }
    if let Some(lang) = Lang::from_path_bytes(rel_path.as_bytes()) {
        let mut scratch = ScannerScratch::new();
        let mut unit = ParsedUnit::default();
        if scan_source(&src_buf, lang, rel_path, &mut scratch, &mut unit) {
            for exact in [true, false] {
                let mut best: Option<(u32, u32, i32)> = None;
                for s in &unit.syms {
                    let nm = strip_raw_ident(unit.str_at(s.name));
                    let ok = if exact {
                        nm == q_name
                    } else {
                        nm.eq_ignore_ascii_case(q_name)
                            || (q_name.len() >= 3
                                && norm_ident_alnum_lower(nm) == norm_ident_alnum_lower(q_name))
                    };
                    if !ok {
                        continue;
                    }
                    let mut bonus = 0i32;
                    if let Some(qs) = q_scope {
                        let sc = strip_raw_ident(unit.str_at(s.scope));
                        if sc == qs {
                            bonus = 1000;
                        } else if sc.eq_ignore_ascii_case(qs)
                            || (sc.is_empty() && path_seg_match(rel_path, qs))
                        {
                            bonus = 400;
                        } else {
                            continue;
                        }
                    }
                    let score = bonus + if (s.flags & SYM_FLAG_PROTOTYPE) == 0 { 5000 } else { 0 };
                    if best.is_none_or(|(_, _, bs)| score > bs) {
                        best = Some((s.attr_start_line, s.end_line, score));
                    }
                }
                if let Some((s_ln, e_ln, _)) = best {
                    return Some((s_ln, e_ln));
                }
            }
        }
    }
    if rel_path.ends_with(".md") || rel_path.ends_with(".mdx") {
        let mut line_offs = Vec::new();
        build_line_offsets(&src_buf, active_tier(), &mut line_offs);
        if !line_offs.is_empty() {
            let actual_lines = if src_buf.ends_with(b"\n") && line_offs.len() > 1 {
                (line_offs.len() - 1) as u32
            } else {
                line_offs.len() as u32
            };
            let norm_q = norm_ident_alnum_lower(q_name);
            let q_words = split_ident_words(q_name);
            for ln in 1..=actual_lines {
                let t = line_slice_utf8(&src_buf, &line_offs, ln).trim();
                let lvl = t.bytes().take_while(|&b| b == b'#').count();
                if (1..=6).contains(&lvl) && t.as_bytes().get(lvl) == Some(&b' ') {
                    let heading = t[lvl + 1..].trim();
                    let norm_h = norm_ident_alnum_lower(heading);
                    if norm_h == norm_q
                        || ident_word_subseq_score(heading, &q_words, &norm_q).is_some()
                    {
                        let mut end_ln = ln;
                        for nxt in (ln + 1)..=ln.saturating_add(120).min(actual_lines) {
                            let nt = line_slice_utf8(&src_buf, &line_offs, nxt).trim();
                            let nlvl = nt.bytes().take_while(|&b| b == b'#').count();
                            if (1..=lvl).contains(&nlvl) && nt.as_bytes().get(nlvl) == Some(&b' ') {
                                break;
                            }
                            end_ln = nxt;
                        }
                        return Some((ln, end_ln.max(ln)));
                    }
                }
            }
        }
    }
    find_unindexed_decl_or_ident_span(&src_buf, q_name, true).map(|(s, e, _, _)| (s, e))
}

fn try_resolve_member_slice(
    rh: &sys::RootDirHandle,
    idx: &MappedIndex,
    fids_opt: Option<&[u32]>,
    query: &str,
) -> Result<Option<(u32, usize, u32, u32)>, IndexCorruptError> {
    let (path_opt, Some(ty_name), member) = parse_qualified_or_path_query(query) else {
        return Ok(None);
    };
    if member.is_empty() {
        return Ok(None);
    }
    let ty_q =
        if let Some(pf) = path_opt { format!("{pf}:{ty_name}") } else { ty_name.to_string() };
    let mut ty_defs = find_ranked_defs_ext(idx, &ty_q, false)?;
    if ty_defs.is_empty() {
        ty_defs = find_ranked_defs_ext(idx, &ty_q, true)?;
    }
    let mut src_buf = Vec::new();
    let mut line_offs = Vec::new();
    for d in ty_defs {
        if let Some(fids) = fids_opt
            && !fids.contains(&d.sym.file_id)
        {
            continue;
        }
        if !matches!(
            d.sym.sym_kind(),
            SymKind::Struct
                | SymKind::Class
                | SymKind::Interface
                | SymKind::Trait
                | SymKind::Enum
                | SymKind::Union
                | SymKind::Contract
                | SymKind::Table
        ) {
            continue;
        }
        let rel = idx.str_span(d.file.path)?;
        if rh.read_rel_bounded_into(rel, MAX_SOURCE_FILE_BYTES, &mut src_buf).is_err()
            || src_buf.is_empty()
        {
            continue;
        }
        build_line_offsets(&src_buf, active_tier(), &mut line_offs);
        if line_offs.is_empty() {
            continue;
        }
        let actual_lines = if src_buf.ends_with(b"\n") && line_offs.len() > 1 {
            (line_offs.len() - 1) as u32
        } else {
            line_offs.len() as u32
        };
        if let Some((fld_ln, _)) = find_member_line_in_type_span(
            &src_buf,
            &line_offs,
            d.sym.decl_line,
            d.sym.end_line,
            actual_lines,
            member,
        ) {
            let (s_ln, e_ln) = if d.sym.end_line.saturating_sub(d.sym.attr_start_line) > 60 {
                (
                    fld_ln.saturating_sub(12).max(d.sym.attr_start_line),
                    fld_ln.saturating_add(18).min(d.sym.end_line),
                )
            } else {
                (d.sym.attr_start_line, d.sym.end_line)
            };
            let local_si = (d.sym_id - d.file.sym_start) as usize;
            return Ok(Some((d.sym.file_id, local_si, s_ln, e_ln)));
        }
    }
    Ok(None)
}

enum InFileFallback {
    Hit {
        fid: u32,
        matched_sym_idx: Option<usize>,
        start_ln: u32,
        end_ln: u32,
        explicit_line_req: Option<u32>,
    },
    OutOfBoundsLine,
    Miss,
}

fn enclosing_sym_at_line(syms: &[DiskSym], ln: u32) -> Option<(usize, u32)> {
    let mut best: Option<(usize, u32)> = None;
    for (si, s) in syms.iter().enumerate() {
        if ln >= s.attr_start_line && ln <= s.end_line {
            let span = s.end_line.saturating_sub(s.attr_start_line);
            if best.is_none_or(|(_, bspan)| span <= bspan) {
                best = Some((si, span));
            }
        }
    }
    best
}

fn try_resolve_in_file_fallback_slice(
    rh: &sys::RootDirHandle,
    idx: &MappedIndex,
    fids: &[u32],
    selector: &str,
    allow_line_sel: bool,
) -> Result<InFileFallback, IndexCorruptError> {
    if fids.is_empty() || selector.is_empty() {
        return Ok(InFileFallback::Miss);
    }

    // Tier 1A: `rg -n` / compiler `<line>:<sym_or_snippet>` (`src/foo.py:42:my_fn` or `42:def my_fn(...)`)
    if let Some((lhs, rhs)) = selector.split_once(':')
        && !rhs.starts_with(':')
        && let Some(lsel) = parse_line_selector(lhs)
    {
        if matches!(lsel, SliceLineSel::ZeroInvalid) || !allow_line_sel {
            return Ok(InFileFallback::OutOfBoundsLine);
        }
        let stripped_rhs = strip_decl_modifiers(rhs);
        let rhs_ident_len = stripped_rhs.bytes().take_while(|&b| is_ident_byte(b)).count();
        let rhs_cand = if rhs_ident_len > 0 { &stripped_rhs[..rhs_ident_len] } else { rhs.trim() };
        if !rhs_cand.is_empty()
            && let Some((fid, si)) = match find_best_sym_across_fids(idx, fids, rhs_cand, true)? {
                Some(h) => Some(h),
                None => find_best_sym_across_fids(idx, fids, rhs_cand, false)?,
            }
        {
            let df = idx.file(fid)?;
            let syms = idx.file_syms(&df)?;
            return Ok(InFileFallback::Hit {
                fid,
                matched_sym_idx: Some(si),
                start_ln: syms[si].attr_start_line,
                end_ln: syms[si].end_line,
                explicit_line_req: None,
            });
        }
        let fid = fids[0];
        let df = idx.file(fid)?;
        let syms = idx.file_syms(&df)?;
        return Ok(match lsel {
            SliceLineSel::Single(line_no) => {
                let (matched_sym_idx, start_ln, end_ln) =
                    if let Some((si, _)) = enclosing_sym_at_line(syms, line_no) {
                        (Some(si), syms[si].attr_start_line, syms[si].end_line)
                    } else {
                        (None, line_no.saturating_sub(5).max(1), line_no.saturating_add(20))
                    };
                InFileFallback::Hit {
                    fid,
                    matched_sym_idx,
                    start_ln,
                    end_ln,
                    explicit_line_req: Some(line_no),
                }
            }
            SliceLineSel::Range(la, lb) => InFileFallback::Hit {
                fid,
                matched_sym_idx: None,
                start_ln: la,
                end_ln: lb,
                explicit_line_req: Some(la),
            },
            SliceLineSel::ZeroInvalid => InFileFallback::OutOfBoundsLine,
        });
    }

    // Tier 1B: `<sym>:<line_or_range>` or `<sym>#L10-L30` (`src/foo.py:my_fn:10-30`)
    let tail_split = selector.rsplit_once('#').or_else(|| {
        let p = selector.rfind(':')?;
        (p > 0 && selector.as_bytes()[p - 1] != b':')
            .then_some((&selector[..p], &selector[p + 1..]))
    });
    if let Some((lhs, rhs)) = tail_split
        && !lhs.is_empty()
        && let Some(rsel) = parse_line_selector(rhs)
    {
        if matches!(rsel, SliceLineSel::ZeroInvalid) || !allow_line_sel {
            return Ok(InFileFallback::OutOfBoundsLine);
        }
        match rsel {
            SliceLineSel::Range(la, lb) => {
                return Ok(InFileFallback::Hit {
                    fid: fids[0],
                    matched_sym_idx: None,
                    start_ln: la,
                    end_ln: lb,
                    explicit_line_req: Some(la),
                });
            }
            SliceLineSel::Single(line_no) => {
                if let Some((fid, si)) = match find_best_sym_across_fids(idx, fids, lhs, true)? {
                    Some(h) => Some(h),
                    None => find_best_sym_across_fids(idx, fids, lhs, false)?,
                } {
                    let df = idx.file(fid)?;
                    let syms = idx.file_syms(&df)?;
                    return Ok(InFileFallback::Hit {
                        fid,
                        matched_sym_idx: Some(si),
                        start_ln: syms[si].attr_start_line,
                        end_ln: syms[si].end_line,
                        explicit_line_req: None,
                    });
                }
                let fid = fids[0];
                let df = idx.file(fid)?;
                let syms = idx.file_syms(&df)?;
                let (matched_sym_idx, start_ln, end_ln) =
                    if let Some((si, _)) = enclosing_sym_at_line(syms, line_no) {
                        (Some(si), syms[si].attr_start_line, syms[si].end_line)
                    } else {
                        (None, line_no.saturating_sub(5).max(1), line_no.saturating_add(20))
                    };
                return Ok(InFileFallback::Hit {
                    fid,
                    matched_sym_idx,
                    start_ln,
                    end_ln,
                    explicit_line_req: Some(line_no),
                });
            }
            SliceLineSel::ZeroInvalid => return Ok(InFileFallback::OutOfBoundsLine),
        }
    }

    let (q_scope, q_name) = split_qualified_query(selector);
    if q_name.is_empty() {
        return Ok(InFileFallback::Miss);
    }

    // Tier 2: `_`-stripped / snake_case <-> camelCase normalized `DiskSym` in `fids` (zero disk I/O)
    let norm_q = norm_ident_alnum_lower(q_name);
    if norm_q.len() >= 3 {
        let mut best: Option<(u32, usize, i32)> = None;
        for &fid in fids {
            let df = idx.file(fid)?;
            let rel_path = idx.str_span(df.path)?;
            let syms = idx.file_syms(&df)?;
            for (si, s) in syms.iter().enumerate() {
                let s_name = strip_raw_ident(idx.str_span(s.name)?);
                if norm_ident_alnum_lower(s_name) != norm_q {
                    continue;
                }
                let mut scope_bonus = 0i32;
                if let Some(qs) = q_scope {
                    let sc = strip_raw_ident(idx.str_span(s.scope)?);
                    if sc == qs || norm_ident_alnum_lower(sc) == norm_ident_alnum_lower(qs) {
                        scope_bonus = 1000;
                    } else if sc.is_empty() && path_seg_match(rel_path, qs) {
                        scope_bonus = 400;
                    } else {
                        continue;
                    }
                }
                let score = s.rank_score as i32
                    + scope_bonus
                    + if (s.flags & SYM_FLAG_PROTOTYPE) == 0 { 10_000 } else { 0 };
                if best.is_none_or(|(_, _, bs)| score > bs) {
                    best = Some((fid, si, score));
                }
            }
        }
        if let Some((fid, si, _)) = best {
            let df = idx.file(fid)?;
            let syms = idx.file_syms(&df)?;
            return Ok(InFileFallback::Hit {
                fid,
                matched_sym_idx: Some(si),
                start_ln: syms[si].attr_start_line,
                end_ln: syms[si].end_line,
                explicit_line_req: None,
            });
        }
    }

    // Tiers 3 & 4 BEFORE fuzzy substring match: exact member/variant or exact unindexed declaration!
    if fids.len() <= 32 {
        let mut src_buf = Vec::new();
        let mut line_offs = Vec::new();
        for &fid in fids {
            let df = idx.file(fid)?;
            let rel = idx.str_span(df.path)?;
            if rh.read_rel_bounded_into(rel, MAX_SOURCE_FILE_BYTES, &mut src_buf).is_err()
                || src_buf.is_empty()
            {
                continue;
            }
            build_line_offsets(&src_buf, active_tier(), &mut line_offs);
            if line_offs.is_empty() {
                continue;
            }
            let actual_lines = if src_buf.ends_with(b"\n") && line_offs.len() > 1 {
                (line_offs.len() - 1) as u32
            } else {
                line_offs.len() as u32
            };
            let syms = idx.file_syms(&df)?;

            // Tier 3: bare struct/class/enum/interface/contract/table field or variant inside `fid`
            if q_scope.is_none() {
                for (si, s) in syms.iter().enumerate() {
                    if !matches!(
                        s.sym_kind(),
                        SymKind::Struct
                            | SymKind::Class
                            | SymKind::Interface
                            | SymKind::Trait
                            | SymKind::Enum
                            | SymKind::Union
                            | SymKind::Contract
                            | SymKind::Table
                    ) {
                        continue;
                    }
                    if let Some((fld_ln, _)) = find_member_line_in_type_span(
                        &src_buf,
                        &line_offs,
                        s.decl_line,
                        s.end_line,
                        actual_lines,
                        q_name,
                    ) {
                        let (s_ln, e_ln) = if s.end_line.saturating_sub(s.attr_start_line) > 60 {
                            (
                                fld_ln.saturating_sub(12).max(s.attr_start_line),
                                fld_ln.saturating_add(18).min(s.end_line),
                            )
                        } else {
                            (s.attr_start_line, s.end_line)
                        };
                        return Ok(InFileFallback::Hit {
                            fid,
                            matched_sym_idx: Some(si),
                            start_ln: s_ln,
                            end_ln: e_ln,
                            explicit_line_req: None,
                        });
                    }
                }
            }

            // Tier 4: exact unindexed local/nested declaration or module variable/dict/prompt
            if let Some((s_ln, e_ln, _, true)) =
                find_unindexed_decl_or_ident_span(&src_buf, q_name, false)
            {
                return Ok(InFileFallback::Hit {
                    fid,
                    matched_sym_idx: None,
                    start_ln: s_ln,
                    end_ln: e_ln,
                    explicit_line_req: None,
                });
            }
        }
    }

    // Tier 4B (formerly 2B): partial word-subsequence / substring `DiskSym` match within narrow `fids` (`<= 8`)
    if norm_q.len() >= 4 && fids.len() <= 8 {
        let q_words = split_ident_words(q_name);
        let mut best: Option<(u32, usize, i32)> = None;
        for &fid in fids {
            let df = idx.file(fid)?;
            let rel_path = idx.str_span(df.path)?;
            let syms = idx.file_syms(&df)?;
            for (si, s) in syms.iter().enumerate() {
                let s_name = strip_raw_ident(idx.str_span(s.name)?);
                let Some(sub_sc) = ident_word_subseq_score(s_name, &q_words, &norm_q) else {
                    continue;
                };
                let mut scope_bonus = 0i32;
                if let Some(qs) = q_scope {
                    let sc = strip_raw_ident(idx.str_span(s.scope)?);
                    if sc == qs || norm_ident_alnum_lower(sc) == norm_ident_alnum_lower(qs) {
                        scope_bonus = 1000;
                    } else if sc.is_empty() && path_seg_match(rel_path, qs) {
                        scope_bonus = 400;
                    } else {
                        continue;
                    }
                }
                let score = s.rank_score as i32
                    + sub_sc
                    + scope_bonus
                    + if (s.flags & SYM_FLAG_PROTOTYPE) == 0 { 10_000 } else { 0 };
                if best.is_none_or(|(_, _, bs)| score > bs) {
                    best = Some((fid, si, score));
                }
            }
        }
        if let Some((fid, si, _)) = best {
            let df = idx.file(fid)?;
            let syms = idx.file_syms(&df)?;
            return Ok(InFileFallback::Hit {
                fid,
                matched_sym_idx: Some(si),
                start_ln: syms[si].attr_start_line,
                end_ln: syms[si].end_line,
                explicit_line_req: None,
            });
        }
    }

    // Tier 5: when a single target file was explicitly requested, whole-word identifier context
    if fids.len() == 1 && q_scope.is_none() {
        let mut src_buf = Vec::new();
        let fid = fids[0];
        let df = idx.file(fid)?;
        let rel = idx.str_span(df.path)?;
        if rh.read_rel_bounded_into(rel, MAX_SOURCE_FILE_BYTES, &mut src_buf).is_ok()
            && !src_buf.is_empty()
            && let Some((s_ln, e_ln, hit_ln, _)) =
                find_unindexed_decl_or_ident_span(&src_buf, q_name, true)
        {
            let syms = idx.file_syms(&df)?;
            if let Some((si, span)) = enclosing_sym_at_line(syms, hit_ln) {
                if span <= 70 {
                    return Ok(InFileFallback::Hit {
                        fid,
                        matched_sym_idx: Some(si),
                        start_ln: syms[si].attr_start_line,
                        end_ln: syms[si].end_line,
                        explicit_line_req: None,
                    });
                }
                return Ok(InFileFallback::Hit {
                    fid,
                    matched_sym_idx: Some(si),
                    start_ln: s_ln,
                    end_ln: e_ln,
                    explicit_line_req: None,
                });
            }
            return Ok(InFileFallback::Hit {
                fid,
                matched_sym_idx: None,
                start_ln: s_ln,
                end_ln: e_ln,
                explicit_line_req: None,
            });
        }
    }

    Ok(InFileFallback::Miss)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_slice_in_dir_padded(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    spec: &str,
    work_dir: Option<&Path>,
    pad_before: u32,
    pad_after: u32,
    json: bool,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_slice_in_dir_budget(ws, idx, spec, work_dir, pad_before, pad_after, None, json, tty)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_slice_in_dir_budget(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    spec: &str,
    work_dir: Option<&Path>,
    pad_before: u32,
    pad_after: u32,
    token_budget: Option<usize>,
    json: bool,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_slice_in_dir_budget_with_miss(
        ws,
        idx,
        spec,
        work_dir,
        pad_before,
        pad_after,
        token_budget,
        json,
        tty,
    )
    .map(|(s, ok, _)| (s, ok))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_slice_in_dir_budget_with_miss(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    spec: &str,
    work_dir: Option<&Path>,
    pad_before: u32,
    pad_after: u32,
    token_budget: Option<usize>,
    json: bool,
    tty: bool,
) -> Result<(String, bool, Option<SliceMissKind>), IndexCorruptError> {
    let rh = sys::RootDirHandle::open(&ws.root);
    let parsed_spec = parse_slice_spec(spec);

    enum ResolvedSlice<'a> {
        Indexed {
            df: DiskFile,
            rel_path: &'a str,
            syms: &'a [DiskSym],
            matched_sym_idx: Option<usize>,
            start_ln: u32,
            end_ln: u32,
            explicit_line_req: Option<u32>,
        },
        NonIndexed {
            rel_path: String,
            start_ln: u32,
            end_ln: u32,
            explicit_line_req: Option<u32>,
        },
    }

    let mut target_slice: Option<ResolvedSlice<'_>> = None;

    let citing_range = is_citing_code_range_spec(spec);
    if let Some((raw_file, selector)) = parsed_spec {
        let fids = resolve_query_file_ids(&ws.root, idx, work_dir, raw_file)?;
        if !fids.is_empty() {
            let allow_line_sel = fids.len() == 1
                || Lang::from_path(Path::new(raw_file.trim_end_matches('/'))).is_some();
            match parse_line_selector_ext(selector, citing_range) {
                Some(SliceLineSel::ZeroInvalid) => {
                    return Ok(slice_miss(json, SliceMissKind::OutOfBoundsLine));
                }
                Some(_) if !allow_line_sel => {
                    return Ok(slice_miss(json, SliceMissKind::OutOfBoundsLine));
                }
                Some(SliceLineSel::Single(line_no)) => {
                    let df = idx.file(fids[0])?;
                    let rel_path = idx.str_span(df.path)?;
                    let syms = idx.file_syms(&df)?;
                    let mut best: Option<(usize, u32)> = None;
                    for (si, s) in syms.iter().enumerate() {
                        if line_no >= s.attr_start_line && line_no <= s.end_line {
                            let span = s.end_line.saturating_sub(s.attr_start_line);
                            if best.is_none_or(|(_, bspan)| span <= bspan) {
                                best = Some((si, span));
                            }
                        }
                    }
                    let (matched_sym_idx, start_ln, end_ln) = if let Some((si, _)) = best {
                        (Some(si), syms[si].attr_start_line, syms[si].end_line)
                    } else {
                        (None, line_no.saturating_sub(5).max(1), line_no.saturating_add(20))
                    };
                    target_slice = Some(ResolvedSlice::Indexed {
                        df,
                        rel_path,
                        syms,
                        matched_sym_idx,
                        start_ln,
                        end_ln,
                        explicit_line_req: Some(line_no),
                    });
                }
                Some(SliceLineSel::Range(la, lb)) => {
                    let df = idx.file(fids[0])?;
                    let rel_path = idx.str_span(df.path)?;
                    let syms = idx.file_syms(&df)?;
                    target_slice = Some(ResolvedSlice::Indexed {
                        df,
                        rel_path,
                        syms,
                        matched_sym_idx: None,
                        start_ln: la,
                        end_ln: lb,
                        explicit_line_req: Some(la),
                    });
                }
                None => {
                    let found = match find_best_sym_across_fids(idx, &fids, selector, true)? {
                        Some(hit) => Some(hit),
                        None => find_best_sym_across_fids(idx, &fids, selector, false)?,
                    };
                    if let Some((fid, si)) = found {
                        let df = idx.file(fid)?;
                        let rel_path = idx.str_span(df.path)?;
                        let syms = idx.file_syms(&df)?;
                        target_slice = Some(ResolvedSlice::Indexed {
                            df,
                            rel_path,
                            syms,
                            matched_sym_idx: Some(si),
                            start_ln: syms[si].attr_start_line,
                            end_ln: syms[si].end_line,
                            explicit_line_req: None,
                        });
                    } else if let Some((fid, si, s_ln, e_ln)) =
                        try_resolve_member_slice(&rh, idx, Some(&fids), selector)?
                    {
                        let df = idx.file(fid)?;
                        let rel_path = idx.str_span(df.path)?;
                        let syms = idx.file_syms(&df)?;
                        target_slice = Some(ResolvedSlice::Indexed {
                            df,
                            rel_path,
                            syms,
                            matched_sym_idx: (si < syms.len()).then_some(si),
                            start_ln: s_ln,
                            end_ln: e_ln,
                            explicit_line_req: None,
                        });
                    } else if let Some(dm) = find_ranked_defs(idx, selector)?.into_iter().next()
                        && (file_references_sym(idx, &fids, selector)?
                            || file_imports_def_file(idx, &fids, dm.sym.file_id)?)
                    {
                        let df = dm.file;
                        let rel_path = idx.str_span(df.path)?;
                        let syms = idx.file_syms(&df)?;
                        let local_si = (dm.sym_id - df.sym_start) as usize;
                        target_slice = Some(ResolvedSlice::Indexed {
                            df,
                            rel_path,
                            syms,
                            matched_sym_idx: (local_si < syms.len()).then_some(local_si),
                            start_ln: dm.sym.attr_start_line,
                            end_ln: dm.sym.end_line,
                            explicit_line_req: None,
                        });
                    } else {
                        match try_resolve_in_file_fallback_slice(
                            &rh,
                            idx,
                            &fids,
                            selector,
                            allow_line_sel,
                        )? {
                            InFileFallback::Hit {
                                fid,
                                matched_sym_idx,
                                start_ln,
                                end_ln,
                                explicit_line_req,
                            } => {
                                let df = idx.file(fid)?;
                                let rel_path = idx.str_span(df.path)?;
                                let syms = idx.file_syms(&df)?;
                                target_slice = Some(ResolvedSlice::Indexed {
                                    df,
                                    rel_path,
                                    syms,
                                    matched_sym_idx,
                                    start_ln,
                                    end_ln,
                                    explicit_line_req,
                                });
                            }
                            InFileFallback::OutOfBoundsLine => {
                                return Ok(slice_miss(json, SliceMissKind::OutOfBoundsLine));
                            }
                            InFileFallback::Miss => {
                                if !json && let Some(&fid) = fids.first() {
                                    let df = idx.file(fid)?;
                                    let rel = disp(idx.str_span(df.path)?, tty);
                                    let syms = idx.file_syms(&df)?;
                                    if !syms.is_empty() {
                                        let mut hint = format!(
                                            "// {rel}: symbol '{}' not found; symbols in file: ",
                                            disp(selector, tty)
                                        );
                                        for (i, s) in syms.iter().take(12).enumerate() {
                                            if i > 0 {
                                                hint.push_str(", ");
                                            }
                                            let nm = disp(idx.str_span(s.name)?, tty);
                                            let _ = write!(
                                                hint,
                                                "{nm} [{}-{}]",
                                                s.attr_start_line, s.end_line
                                            );
                                        }
                                        if syms.len() > 12 {
                                            let _ = write!(hint, ", +{} more", syms.len() - 12);
                                        }
                                        hint.push('\n');
                                        return Ok((
                                            hint,
                                            false,
                                            Some(SliceMissKind::MissingSymInFile),
                                        ));
                                    }
                                }
                                return Ok(slice_miss(json, SliceMissKind::MissingSymInFile));
                            }
                        }
                    }
                }
            }
        } else if let Some(non_idx_rel) =
            resolve_existing_rel_path(&ws.root, &rh, work_dir, raw_file)
        {
            match parse_line_selector_ext(selector, citing_range) {
                Some(SliceLineSel::Range(la, lb)) => {
                    target_slice = Some(ResolvedSlice::NonIndexed {
                        rel_path: non_idx_rel,
                        start_ln: la,
                        end_ln: lb,
                        explicit_line_req: Some(la),
                    });
                }
                Some(SliceLineSel::Single(line_no)) => {
                    target_slice = Some(ResolvedSlice::NonIndexed {
                        rel_path: non_idx_rel,
                        start_ln: line_no.saturating_sub(5).max(1),
                        end_ln: line_no.saturating_add(20),
                        explicit_line_req: Some(line_no),
                    });
                }
                Some(SliceLineSel::ZeroInvalid) => {
                    return Ok(slice_miss(json, SliceMissKind::OutOfBoundsLine));
                }
                None => {
                    if let Some((s_ln, e_ln)) =
                        try_slice_non_indexed_symbol(&rh, &non_idx_rel, selector)
                    {
                        target_slice = Some(ResolvedSlice::NonIndexed {
                            rel_path: non_idx_rel,
                            start_ln: s_ln,
                            end_ln: e_ln,
                            explicit_line_req: None,
                        });
                    } else {
                        return Ok(slice_miss(json, SliceMissKind::MissingSymInFile));
                    }
                }
            }
        } else if looks_like_file_path(raw_file)
            || parse_line_selector_ext(selector, citing_range).is_some()
        {
            return Ok(slice_miss(json, SliceMissKind::MissingFile));
        }
    }

    let make_bare_file_slice =
        |existing_rel: String| -> Result<ResolvedSlice<'_>, IndexCorruptError> {
            if let Some(fid) = idx.find_exact_file_id(&existing_rel)? {
                let df = idx.file(fid)?;
                let rel_path = idx.str_span(df.path)?;
                let syms = idx.file_syms(&df)?;
                Ok(ResolvedSlice::Indexed {
                    df,
                    rel_path,
                    syms,
                    matched_sym_idx: None,
                    start_ln: 1,
                    end_ln: 200,
                    explicit_line_req: None,
                })
            } else {
                Ok(ResolvedSlice::NonIndexed {
                    rel_path: existing_rel,
                    start_ln: 1,
                    end_ln: 200,
                    explicit_line_req: None,
                })
            }
        };

    if target_slice.is_none() {
        let explicit_path_hint = looks_like_file_path(spec) || spec.contains('.');
        let known_src_ext = Lang::from_path_bytes(spec.as_bytes()).is_some();
        if parsed_spec.is_none()
            && explicit_path_hint
            && let Some(existing_rel) = resolve_existing_rel_path(&ws.root, &rh, work_dir, spec)
        {
            target_slice = Some(make_bare_file_slice(existing_rel)?);
        } else if parsed_spec.is_none()
            && let Some(dir_rel) = resolve_existing_dir_rel_path(&ws.root, &rh, work_dir, spec)
        {
            // When an agent runs `zmap slice <dir>`, check barrel entry files first (`mod.rs`,
            // `lib.rs`, `index.tsx`, `index.ts`, `index.js`, `__init__.py`) or emit a compact
            // directory outline in text mode so directory targets succeed cleanly!
            const BARRELS: [&str; 6] =
                ["mod.rs", "lib.rs", "index.tsx", "index.ts", "index.js", "__init__.py"];
            let mut barrel_fid = None;
            for b in BARRELS {
                let cand = format!("{dir_rel}/{b}");
                if let Some(fid) = idx.find_exact_file_id(&cand)? {
                    barrel_fid = Some(fid);
                    break;
                }
            }
            if !json && index_has_scope_prefix(idx, &dir_rel)? {
                let (out_txt, _) = run_outline_ext(
                    ws,
                    idx,
                    &OutlineOpts {
                        scope_rel: dir_rel,
                        max_depth: None,
                        exported_only: false,
                        token_budget: Some(token_budget.unwrap_or(1_200)),
                        json: false,
                    },
                    false,
                    u64::MAX,
                    None,
                    tty,
                )?;
                if !out_txt.is_empty() {
                    return Ok((out_txt, true, None));
                }
            }
            if let Some(fid) = barrel_fid {
                let df = idx.file(fid)?;
                let rel_path = idx.str_span(df.path)?;
                let syms = idx.file_syms(&df)?;
                target_slice = Some(ResolvedSlice::Indexed {
                    df,
                    rel_path,
                    syms,
                    matched_sym_idx: None,
                    start_ln: 1,
                    end_ln: 200,
                    explicit_line_req: None,
                });
            }
        } else if parsed_spec.is_none()
            && (looks_like_file_path(spec) || known_src_ext)
            && let Some(&fid) = resolve_query_file_ids(&ws.root, idx, work_dir, spec)?.first()
        {
            let df = idx.file(fid)?;
            let rel_path = idx.str_span(df.path)?;
            let syms = idx.file_syms(&df)?;
            target_slice = Some(ResolvedSlice::Indexed {
                df,
                rel_path,
                syms,
                matched_sym_idx: None,
                start_ln: 1,
                end_ln: 200,
                explicit_line_req: None,
            });
        }

        if target_slice.is_none() {
            if let Some(dm) = find_ranked_defs(idx, spec)?.into_iter().next() {
                let df = dm.file;
                let rel_path = idx.str_span(df.path)?;
                let syms = idx.file_syms(&df)?;
                let local_si = (dm.sym_id - df.sym_start) as usize;
                target_slice = Some(ResolvedSlice::Indexed {
                    df,
                    rel_path,
                    syms,
                    matched_sym_idx: (local_si < syms.len()).then_some(local_si),
                    start_ln: dm.sym.attr_start_line,
                    end_ln: dm.sym.end_line,
                    explicit_line_req: None,
                });
            } else if let Some((fid, si, s_ln, e_ln)) =
                try_resolve_member_slice(&rh, idx, None, spec)?
            {
                let df = idx.file(fid)?;
                let rel_path = idx.str_span(df.path)?;
                let syms = idx.file_syms(&df)?;
                target_slice = Some(ResolvedSlice::Indexed {
                    df,
                    rel_path,
                    syms,
                    matched_sym_idx: (si < syms.len()).then_some(si),
                    start_ln: s_ln,
                    end_ln: e_ln,
                    explicit_line_req: None,
                });
            } else if parsed_spec.is_none()
                && let Some(existing_rel) = resolve_existing_rel_path(&ws.root, &rh, work_dir, spec)
            {
                target_slice = Some(make_bare_file_slice(existing_rel)?);
            } else if parsed_spec.is_none()
                && let Some(&fid) = resolve_query_file_ids(&ws.root, idx, work_dir, spec)?.first()
            {
                let df = idx.file(fid)?;
                let rel_path = idx.str_span(df.path)?;
                let syms = idx.file_syms(&df)?;
                target_slice = Some(ResolvedSlice::Indexed {
                    df,
                    rel_path,
                    syms,
                    matched_sym_idx: None,
                    start_ln: 1,
                    end_ln: 200,
                    explicit_line_req: None,
                });
            } else {
                let kind = if looks_like_file_path(spec) {
                    SliceMissKind::MissingFile
                } else {
                    SliceMissKind::BareSym
                };
                return Ok(slice_miss(json, kind));
            }
        }
    }

    let Some(resolved) = target_slice else {
        return Ok(slice_miss(json, SliceMissKind::BareSym));
    };

    let (rel_path_ref, start_ln, end_ln, explicit_line_req, is_non_indexed) = match &resolved {
        ResolvedSlice::Indexed { rel_path, start_ln, end_ln, explicit_line_req, .. } => {
            (*rel_path, *start_ln, *end_ln, *explicit_line_req, false)
        }
        ResolvedSlice::NonIndexed { rel_path, start_ln, end_ln, explicit_line_req } => {
            (rel_path.as_str(), *start_ln, *end_ln, *explicit_line_req, true)
        }
    };

    let mut src_buf = Vec::new();
    if rh.read_rel_bounded_into(rel_path_ref, MAX_SOURCE_FILE_BYTES, &mut src_buf).is_err()
        || src_buf.is_empty()
        || (is_non_indexed && src_buf[..src_buf.len().min(8192)].contains(&0))
    {
        return Ok(slice_miss(json, SliceMissKind::MissingFile));
    }
    let mut line_offs = Vec::new();
    build_line_offsets(&src_buf, active_tier(), &mut line_offs);
    if line_offs.is_empty() {
        return Ok(slice_miss(json, SliceMissKind::MissingFile));
    }
    let actual_lines = if src_buf.ends_with(b"\n") && line_offs.len() > 1 {
        (line_offs.len() - 1) as u32
    } else {
        line_offs.len() as u32
    };
    if explicit_line_req.is_some_and(|req| req > actual_lines) {
        return Ok(slice_miss(json, SliceMissKind::OutOfBoundsLine));
    }
    let s_ln = start_ln.saturating_sub(pad_before).max(1).clamp(1, actual_lines);
    let mut e_ln = end_ln.saturating_add(pad_after).clamp(s_ln, actual_lines);
    let mut omitted_slice_lines = 0usize;
    if let Some(b) = token_budget
        && b > 0
    {
        let total_lns = (e_ln - s_ln + 1) as usize;
        let mut used = (rel_path_ref.len() / 3).max(4);
        let mut keep = 0usize;
        for ln in s_ln..=e_ln {
            let bs = line_offs[(ln - 1) as usize] as usize;
            let be = line_offs.get(ln as usize).map_or(src_buf.len(), |&o| o as usize);
            let lt = ((be.saturating_sub(bs) + 8) * 2).div_ceil(7).max(2);
            if keep > 0 && used + lt > b {
                break;
            }
            used += lt;
            keep += 1;
        }
        if keep > 0 && keep < total_lns {
            omitted_slice_lines = total_lns - keep;
            e_ln = s_ln + (keep as u32) - 1;
        }
    }
    let byte_s = line_offs[(s_ln - 1) as usize] as usize;
    let byte_e = line_offs.get(e_ln as usize).map_or(src_buf.len(), |&off| off as usize);
    let raw_slice = String::from_utf8_lossy(&src_buf[byte_s..byte_e]);

    let mut helper_stubs: Vec<(u32, SymKind, &str)> = Vec::new();
    if omitted_slice_lines == 0
        && let ResolvedSlice::Indexed { df, syms, matched_sym_idx: Some(si), .. } = &resolved
    {
        let global_sid = df.sym_start + (*si as u32);
        let mut called_names: HashSet<&str> = HashSet::new();
        for r in idx.file_refs(df)? {
            if r.enclosing_sym == global_sid {
                called_names.insert(idx.str_span(r.name())?);
            }
        }
        for (oi, os) in syms.iter().enumerate() {
            if oi != *si
                && !(os.decl_line >= s_ln && os.end_line <= e_ln)
                && called_names.contains(idx.str_span(os.name)?)
            {
                helper_stubs.push((os.decl_line, os.sym_kind(), idx.str_span(os.sig)?));
            }
        }
    }

    if json {
        let mut out = String::with_capacity(raw_slice.len() + 256);
        jput!(
            &mut out,
            "{\"path\":",
            (rel_path_ref),
            [",\"start_line\":{s_ln},\"end_line\":{e_ln},\"code\":"],
            (raw_slice.as_ref()),
            ",\"helper_stubs\":["
        );
        for (i, (ln, k, sig)) in helper_stubs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            jput!(&mut out, ["{{\"line\":{ln},\"kind\":\"{}\",\"sig\":", k.label()], (sig), "}");
        }
        out.push_str("]}\n");
        return Ok((out, true, None));
    }

    let mut out = String::with_capacity(raw_slice.len() + 256);
    let _ = writeln!(out, "// {}:{}-{}", disp(rel_path_ref, tty), s_ln, e_ln);
    for (idx_ln, line_str) in raw_slice.lines().enumerate() {
        let ln_no = s_ln + (idx_ln as u32);
        let _ = writeln!(out, "{ln_no:>4} | {}", disp(line_str, tty));
    }
    if omitted_slice_lines > 0 {
        let _ = writeln!(out, "// ... {omitted_slice_lines} more lines omitted (--budget)");
    }
    if !helper_stubs.is_empty() {
        out.push_str("\n// Same-file referenced helper signatures:\n");
        for (ln, _, sig) in &helper_stubs {
            let _ = writeln!(out, "//   line {ln}: {}", disp(sig, tty));
        }
    }
    Ok((out, true, None))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_files(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    work_dir: Option<&Path>,
    raw_scopes: &[String],
    no_tests: bool,
    lang_mask: u64,
    ignore_case: bool,
    limit: Option<usize>,
    token_budget: Option<usize>,
    json: bool,
    tty: bool,
) -> Result<(String, usize), IndexCorruptError> {
    let mut norm_filters: Vec<String> = Vec::with_capacity(raw_scopes.len());
    for rs in raw_scopes {
        let t = rs.trim();
        if t.is_empty() || t == "." || t == "./" {
            continue;
        }
        let (norm, wd_cand) = normalize_user_rel_path(&ws.root, work_dir, t);
        let chosen = if Path::new(t).is_absolute() || work_dir.is_some_and(|wd| wd.join(t).exists())
        {
            wd_cand.unwrap_or(norm)
        } else {
            norm
        };
        let clean = chosen.trim_matches('/').to_string();
        if !clean.is_empty() {
            norm_filters.push(if ignore_case { clean.to_ascii_lowercase() } else { clean });
        }
    }

    let mut rows: Vec<(&str, DiskFile, u64)> = Vec::new();
    let mut scoped_bytes = 0usize;
    for df in idx.all_files()? {
        if !file_matches_lang(df, lang_mask) || (no_tests && (df.flags & FILE_FLAG_TEST) != 0) {
            continue;
        }
        let rel = idx.str_span(df.path)?;
        if !norm_filters.is_empty() {
            let matched = norm_filters.iter().any(|flt| {
                if has_glob_meta(flt) {
                    glob_match_path(flt, rel, ignore_case)
                } else if ignore_case {
                    rel.to_ascii_lowercase().contains(flt.as_str())
                } else {
                    rel == flt.as_str()
                        || rel.strip_prefix(flt.as_str()).is_some_and(|r| r.starts_with('/'))
                        || path_matches_filter(rel, flt)
                        || rel.contains(flt.as_str())
                }
            });
            if !matched {
                continue;
            }
        }
        scoped_bytes = scoped_bytes.saturating_add(df.size as usize);
        let diff_mult: u64 = if (df.flags & FILE_FLAG_DIRTY) != 0 { 300 } else { 100 };
        let test_div: u64 = if (df.flags & FILE_FLAG_TEST) != 0 { 4 } else { 1 };
        let prio = ((df.pagerank_milli as u64).max(50) * diff_mult) / test_div;
        rows.push((rel, *df, prio));
    }

    rows.sort_unstable_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(b.0)));
    if let Some(lim) = limit {
        rows.truncate(lim);
    }
    let mut omitted_files = 0usize;
    if let Some(b) = token_budget {
        let cap = if b == 0 { 0 } else { (b / 10).max(1) };
        if rows.len() > cap {
            omitted_files = rows.len() - cap;
            rows.truncate(cap);
        }
    }

    if json {
        let mut out = String::with_capacity(rows.len() * 96 + 32);
        out.push_str("{\"files\":[");
        for (i, (rel, df, _)) in rows.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            jput!(
                &mut out,
                "{\"path\":",
                (rel),
                [
                    ",\"lang\":\"{}\",\"symbols\":{},\"lines\":{},\"bytes\":{},\"pagerank\":{},\"dirty\":{},\"test\":{}}}",
                    df.lang_enum().label(),
                    df.sym_count,
                    df.line_count,
                    df.size,
                    df.pagerank_milli,
                    (df.flags & FILE_FLAG_DIRTY) != 0,
                    (df.flags & FILE_FLAG_TEST) != 0
                ]
            );
        }
        out.push_str("]}\n");
        return Ok((out, scoped_bytes));
    }

    let mut out = String::with_capacity(rows.len() * 64 + 16);
    for (rel, df, _) in &rows {
        let _ = writeln!(
            out,
            "{}\t({} syms, {} lines, {})",
            disp(rel, tty),
            df.sym_count,
            df.line_count,
            df.lang_enum().label()
        );
    }
    if omitted_files > 0 {
        let _ = writeln!(out, "// ... {omitted_files} more files omitted (--budget)");
    }
    Ok((out, scoped_bytes))
}
