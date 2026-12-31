//! Execution engine for the 5 native `zmap` subcommands:
//! `outline`, `def`, `refs`, `impact`, and `slice` (token-miserly text + `--json`).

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
        REF_FLAG_STATIC_PATH, REF_FLAG_TEST, RefKind, SYM_FLAG_EXPORTED, SYM_FLAG_PROTOTYPE,
        SYM_FLAG_REEXPORT, SYM_FLAG_TEST, SymKind,
    },
    simd::{active_tier, build_line_offsets},
    sys::{self, MAX_SOURCE_FILE_BYTES, json_escape_into, sanitize_tty_str},
};

#[derive(Clone, Debug)]
pub struct OutlineOpts {
    pub scope_rel: String,
    pub max_depth: Option<usize>,
    pub exported_only: bool,
    pub token_budget: Option<usize>,
    pub json: bool,
}

#[derive(Clone, Debug)]
pub struct RefsOpts {
    pub symbol: String,
    pub callers_only: bool,
    pub impls_only: bool,
    pub no_tests: bool,
    pub json: bool,
}

#[derive(Clone, Debug)]
pub struct ImpactOpts {
    pub target: Option<String>,
    pub git_diff: bool,
    pub max_depth: usize,
    pub json: bool,
}

#[inline]
fn estimate_tokens(s: &str) -> usize {
    // Standard code BPE approximation (~3.6–4.0 bytes/token, conservative ceil at 3.5B/tok)
    (s.len() * 2).div_ceil(7).max(1)
}

#[inline]
fn disp(raw: &str, tty: bool) -> std::borrow::Cow<'_, str> {
    sanitize_tty_str(raw, tty)
}

#[inline]
fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    json_escape_into(s, out);
    out.push('"');
}

macro_rules! jput_one {
    ($out:expr, ($s:expr)) => {
        push_json_str($out, $s)
    };
    ($out:expr, [$fmt:literal $(, $arg:expr)*]) => {
        let _ = write!($out, $fmt $(, $arg)*);
    };
    ($out:expr, $lit:literal) => {
        $out.push_str($lit)
    };
}

macro_rules! jput {
    ($out:expr $(, $part:tt)+) => {{
        $( jput_one!($out, $part); )+
    }};
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Checks whether `sig` already contains `scope::` or `scope.` at an identifier boundary
/// (e.g. `void User::save()` or `User.save = ...`), without falsely matching `fn check(id: &UserId)`.
fn sig_has_scope_prefix(sig: &str, scope: &str) -> bool {
    if scope.is_empty() || sig.len() <= scope.len() {
        return false;
    }
    let sb = sig.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = sig[start..].find(scope) {
        let pos = start + rel;
        let end = pos + scope.len();
        let left_ok = pos == 0 || !is_ident_byte(sb[pos - 1]);
        if left_ok && (sb[end..].starts_with(b"::") || sb[end..].starts_with(b".")) {
            return true;
        }
        start = pos + 1;
        while start < sig.len() && !sig.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

#[inline]
fn strip_raw_ident(s: &str) -> &str {
    s.strip_prefix("r#").filter(|r| !r.is_empty()).unwrap_or(s)
}

#[inline]
fn path_seg_match(rel_path: &str, q: &str) -> bool {
    let file_stem =
        rel_path.rsplit('/').next().unwrap_or(rel_path).split('.').next().unwrap_or(rel_path);
    file_stem.eq_ignore_ascii_case(q) || rel_path.split('/').any(|seg| seg.eq_ignore_ascii_case(q))
}

fn path_matches_filter(rel_path: &str, pf_raw: &str) -> bool {
    let norm_cow = if pf_raw.contains('\\') {
        std::borrow::Cow::Owned(pf_raw.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(pf_raw)
    };
    let pf = norm_cow.trim_start_matches("./").trim_end_matches('/');
    if pf.is_empty() {
        return true;
    }
    if rel_path == pf || rel_has_path_suffix(rel_path, pf) {
        return true;
    }
    if crate::model::Lang::from_path(Path::new(pf)).is_none() {
        if let Some(rest) = rel_path.strip_prefix(pf)
            && (rest.starts_with('/') || rest.starts_with('.'))
        {
            return true;
        }
        for (idx, _) in rel_path.match_indices('/') {
            if let Some(rest) = rel_path[idx + 1..].strip_prefix(pf)
                && (rest.starts_with('/') || rest.starts_with('.'))
            {
                return true;
            }
        }
    }
    false
}

fn split_scope_and_name(q: &str) -> (Option<&str>, &str) {
    if let Some((lhs, rhs)) = q.rsplit_once("::")
        && !lhs.is_empty()
        && !rhs.is_empty()
    {
        let sc = strip_raw_ident(lhs.rsplit("::").next().unwrap_or(lhs));
        return (Some(sc), strip_raw_ident(rhs));
    }
    if let Some((lhs, rhs)) = q.rsplit_once('.')
        && !lhs.is_empty()
        && !rhs.is_empty()
        && !rhs.contains('/')
    {
        let sc = strip_raw_ident(lhs.rsplit('.').next().unwrap_or(lhs));
        return (Some(sc), strip_raw_ident(rhs));
    }
    if let Some((lhs, rhs)) = q.rsplit_once(':')
        && !lhs.is_empty()
        && !rhs.is_empty()
    {
        let sc = strip_raw_ident(lhs.rsplit(':').next().unwrap_or(lhs));
        return (Some(sc), strip_raw_ident(rhs));
    }
    (None, strip_raw_ident(q))
}

fn parse_qualified_or_path_query(q: &str) -> (Option<&str>, Option<&str>, &str) {
    let qt = q.trim();
    if let Some((fpart, rhs)) = parse_slice_spec(qt)
        && looks_like_file_path(fpart)
    {
        let (sc, nm) = split_scope_and_name(rhs);
        return (Some(fpart), sc, nm);
    }
    let (sc, nm) = split_scope_and_name(qt);
    (None, sc, nm)
}

fn split_qualified_query(q: &str) -> (Option<&str>, &str) {
    let (_, sc, nm) = parse_qualified_or_path_query(q);
    (sc, nm)
}

pub(crate) fn parse_lang_mask(raw: &str) -> u64 {
    use crate::model::Lang;
    const fn bit(l: Lang) -> u64 {
        1u64 << ((l as u8) & 63)
    }
    let mut acc = 0u64;
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let low = part.to_ascii_lowercase();
        let m = match low.as_str() {
            "rs" | "rust" => bit(Lang::Rust),
            "ts" | "typescript" | "mts" | "cts" => bit(Lang::TypeScript) | bit(Lang::Tsx),
            "tsx" => bit(Lang::Tsx) | bit(Lang::TypeScript),
            "jsx" => bit(Lang::Tsx) | bit(Lang::JavaScript),
            "js" | "javascript" | "mjs" | "cjs" => bit(Lang::JavaScript) | bit(Lang::Tsx),
            "py" | "python" | "pyi" | "pyw" => bit(Lang::Python),
            "go" | "golang" => bit(Lang::Go),
            "c" | "h" => bit(Lang::C) | bit(Lang::Cpp),
            "cpp" | "c++" | "cxx" | "cc" | "hpp" | "hxx" | "hh" | "cu" | "cuh" => {
                bit(Lang::Cpp) | bit(Lang::C)
            }
            "java" => bit(Lang::Java),
            "sol" | "solidity" => bit(Lang::Solidity),
            "sql" | "postgres" | "postgresql" | "sqlite" | "mysql" => bit(Lang::Sql),
            other => {
                let ext = match other {
                    "csharp" | "c#" => "cs",
                    "ruby" => "rb",
                    "kotlin" => "kt",
                    "elixir" => "ex",
                    "haskell" => "hs",
                    "ocaml" => "ml",
                    "shell" | "bash" | "zsh" => "sh",
                    s => s.trim_start_matches('.'),
                };
                let probe = format!("x.{ext}");
                Lang::from_path_bytes(probe.as_bytes()).map_or(0, bit)
            }
        };
        if m == 0 {
            // Tolerate unrecognized language hints without failing the query
            return u64::MAX;
        }
        acc |= m;
    }
    if acc == 0 { u64::MAX } else { acc }
}

#[inline]
fn file_matches_lang(df: &DiskFile, lang_mask: u64) -> bool {
    lang_mask == u64::MAX || (lang_mask & (1u64 << (df.lang & 63))) != 0
}

// ==================== 1. OUTLINE ====================

pub fn run_outline(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &OutlineOpts,
    tty: bool,
) -> Result<String, IndexCorruptError> {
    run_outline_with_bytes(ws, idx, opts, tty).map(|(s, _)| s)
}

pub fn run_outline_with_bytes(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &OutlineOpts,
    tty: bool,
) -> Result<(String, usize), IndexCorruptError> {
    run_outline_ext(ws, idx, opts, false, u64::MAX, None, tty)
}

pub(crate) fn run_outline_ext(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &OutlineOpts,
    no_tests: bool,
    lang_mask: u64,
    limit: Option<usize>,
    tty: bool,
) -> Result<(String, usize), IndexCorruptError> {
    let total_files = idx.trailer.files.count as usize;
    // Fast path: reuse precomputed `FILE_FLAG_DIRTY` bit on `DiskFile` (ZERO RAM & ZERO I/O!)
    // unless `.git/index` was modified at or after `idx.trailer.created_unix_sec` (e.g. `git add`/`commit`).
    let git_idx = if opts.token_budget.is_some()
        && let Some(gd) = &ws.git_dir
        && sys::stat_nofollow(&gd.join("index"))
            .is_ok_and(|m| m.mtime_sec >= idx.trailer.created_unix_sec)
    {
        crate::git::parse_git_index(gd, ws.common_git_dir.as_deref())
    } else {
        None
    };

    let scope_norm = opts.scope_rel.trim_matches('/');
    struct CandSym<'a> {
        fid: u32,
        rel_path: &'a str,
        sym: DiskSym,
        priority: u64,
        est_toks: usize,
    }

    // When `scope_norm` is specified, binary-search `idx.file(mid)` directly (`O(log F + K)` page faults
    // instead of faulting all `files` pages upfront!). When unscoped, slice `all_files` once.
    // When `scope_norm` is empty, `opts.max_depth` is `None`, and `git_idx` is `None`,
    // defer `idx.str_span(df.path)` until AFTER `select_nth_unstable_by` truncates 50,000+ files
    // down to `keep_files` (`384..2048`), avoiding ~900 4-KiB `arena` page faults & MAC checks!
    let defer_path_str = scope_norm.is_empty() && opts.max_depth.is_none() && git_idx.is_none();
    let mut scoped_bytes = 0usize;
    let mut eligible_files: Vec<(u32, DiskFile, &str, u64)> =
        Vec::with_capacity(total_files.min(4096));
    let mut push_if_eligible = |fid: u32, df: DiskFile| -> Result<bool, IndexCorruptError> {
        if defer_path_str {
            if !file_matches_lang(&df, lang_mask) || (no_tests && (df.flags & FILE_FLAG_TEST) != 0)
            {
                return Ok(true);
            }
            scoped_bytes = scoped_bytes.saturating_add(df.size as usize);
            if df.sym_count == 0 {
                return Ok(true);
            }
            let diff_mult: u64 = if (df.flags & FILE_FLAG_DIRTY) != 0 { 300 } else { 100 };
            let test_div: u64 = if (df.flags & FILE_FLAG_TEST) != 0 { 4 } else { 1 };
            let file_upper = ((df.pagerank_milli as u64).max(50) * diff_mult) / test_div;
            eligible_files.push((fid, df, "", file_upper));
            return Ok(true);
        }
        let rel = idx.str_span(df.path)?;
        if !scope_norm.is_empty() && !rel.starts_with(scope_norm) {
            return Ok(false);
        }
        if !scope_norm.is_empty()
            && rel != scope_norm
            && !rel.strip_prefix(scope_norm).is_some_and(|r| r.starts_with('/'))
        {
            return Ok(true);
        }
        if !file_matches_lang(&df, lang_mask) || (no_tests && (df.flags & FILE_FLAG_TEST) != 0) {
            return Ok(true);
        }
        if let Some(md) = opts.max_depth {
            let sub = if scope_norm.is_empty() {
                rel
            } else {
                rel.strip_prefix(scope_norm).unwrap_or(rel).trim_start_matches('/')
            };
            if sub.bytes().filter(|&b| b == b'/').count() >= md {
                return Ok(true);
            }
        }
        scoped_bytes = scoped_bytes.saturating_add(df.size as usize);
        if df.sym_count == 0 {
            return Ok(true);
        }
        let is_dirty = if let Some(gi) = &git_idx {
            !gi.is_stat_clean_disk_file(
                rel.as_bytes(),
                df.mtime_sec,
                df.mtime_nsec,
                df.size,
                df.ino_lo,
            )
        } else {
            (df.flags & FILE_FLAG_DIRTY) != 0
        };
        let diff_mult: u64 = if is_dirty { 300 } else { 100 };
        let test_div: u64 = if (df.flags & FILE_FLAG_TEST) != 0 { 4 } else { 1 };
        let file_upper = ((df.pagerank_milli as u64).max(50) * diff_mult) / test_div;
        eligible_files.push((fid, df, rel, file_upper));
        Ok(true)
    };

    if scope_norm.is_empty() {
        for (fid, &df) in idx.all_files()?.iter().enumerate() {
            let _ = push_if_eligible(fid as u32, df)?;
        }
    } else {
        let (mut lo, mut hi) = (0usize, total_files);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let df_mid = idx.file(mid as u32)?;
            if idx.str_span(df_mid.path)? < scope_norm {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        for fid in lo..total_files {
            if !push_if_eligible(fid as u32, idx.file(fid as u32)?)? {
                break;
            }
        }
    }

    if let Some(budget) = opts.token_budget
        && eligible_files.len() > 1_024
    {
        let keep_files = (budget / 2).clamp(384, 2_048).min(eligible_files.len());
        eligible_files.select_nth_unstable_by(keep_files - 1, |a, b| {
            b.3.cmp(&a.3).then_with(|| a.0.cmp(&b.0))
        });
        eligible_files.truncate(keep_files);
    }

    if defer_path_str {
        for entry in &mut eligible_files {
            entry.2 = idx.str_span(entry.1.path)?;
        }
    }

    let mut cands: Vec<CandSym<'_>> = Vec::new();
    for &(fid, ref df, rel, file_upper) in &eligible_files {
        for &s in idx.file_syms(df)? {
            if (opts.exported_only && (s.flags & SYM_FLAG_EXPORTED) == 0)
                || (no_tests && (s.flags & SYM_FLAG_TEST) != 0)
            {
                continue;
            }
            // Read inline `Span32.len` directly from `DiskSym` without faulting `arena` pages
            // for thousands of symbols that `--budget` will discard!
            let (sig_len, doc_len) = (s.sig.len as usize, s.doc.len as usize);
            let line_bytes = if opts.json {
                sig_len + doc_len + (s.name.len as usize) + 72
            } else {
                sig_len + doc_len.min(60) + 18
            };
            let est_toks = (line_bytes * 2).div_ceil(7).max(4);
            let exp_mult: u64 = if (s.flags & SYM_FLAG_EXPORTED) != 0 { 150 } else { 85 };
            let prio = (file_upper * (s.rank_score as u64).max(10) * exp_mult) / 10_000;
            cands.push(CandSym { fid, rel_path: rel, sym: s, priority: prio, est_toks });
        }
    }

    // Apply `--budget <tokens>` and/or `-n/--limit` via PageRank + git-diff priority selection
    if opts.token_budget.is_some() || limit.is_some_and(|max_n| cands.len() > max_n) {
        cands.sort_unstable_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.fid.cmp(&b.fid))
                .then_with(|| a.sym.decl_line.cmp(&b.sym.decl_line))
        });
        let max_items = limit.unwrap_or(usize::MAX);
        if let Some(budget) = opts.token_budget {
            let mut used_toks = if opts.json { 4usize } else { 0usize };
            let mut seen_files: HashSet<u32> = HashSet::new();
            let mut kept = Vec::with_capacity(cands.len().min(512).min(max_items));
            for c in cands {
                if kept.len() >= max_items {
                    break;
                }
                let file_hdr_toks = if seen_files.contains(&c.fid) {
                    0
                } else {
                    estimate_tokens(c.rel_path) + if opts.json { 12 } else { 2 }
                };
                if used_toks + file_hdr_toks + c.est_toks > budget {
                    if !kept.is_empty() {
                        continue;
                    }
                    if budget == 0 {
                        break;
                    }
                }
                used_toks += file_hdr_toks + c.est_toks;
                seen_files.insert(c.fid);
                kept.push(c);
                if used_toks >= budget {
                    break;
                }
            }
            cands = kept;
        } else {
            cands.truncate(max_items);
        }
        cands.sort_unstable_by(|a, b| {
            a.fid.cmp(&b.fid).then_with(|| a.sym.decl_line.cmp(&b.sym.decl_line))
        });
    }

    if opts.json {
        let mut out = String::with_capacity(cands.len() * 128 + 64);
        out.push_str("{\"files\":[");
        let mut cur_fid = u32::MAX;
        let (mut first_file, mut first_sym) = (true, true);
        for c in &cands {
            if c.fid != cur_fid {
                if !first_file {
                    out.push_str("]},");
                }
                first_file = false;
                cur_fid = c.fid;
                first_sym = true;
                let df = idx.file(c.fid)?;
                jput!(
                    &mut out,
                    "{\"path\":",
                    (c.rel_path),
                    [
                        ",\"lang\":\"{}\",\"pagerank\":{},\"symbols\":[",
                        df.lang_enum().label(),
                        df.pagerank_milli
                    ]
                );
            }
            if !first_sym {
                out.push(',');
            }
            first_sym = false;
            let s = &c.sym;
            let (name, scope) = (idx.str_span(s.name)?, idx.str_span(s.scope)?);
            let (sig, doc, route) =
                (idx.str_span(s.sig)?, idx.str_span(s.doc)?, idx.str_span(s.route)?);
            jput!(
                &mut out,
                "{\"name\":",
                (name),
                [
                    ",\"kind\":\"{}\",\"line\":{},\"end_line\":{},\"exported\":{}",
                    s.sym_kind().label(),
                    s.decl_line,
                    s.end_line,
                    (s.flags & SYM_FLAG_EXPORTED) != 0
                ]
            );
            if !scope.is_empty() {
                jput!(&mut out, ",\"scope\":", (scope));
            }
            if !route.is_empty() {
                jput!(&mut out, ",\"route\":", (route));
            }
            jput!(&mut out, ",\"sig\":", (sig));
            if !doc.is_empty() {
                jput!(&mut out, ",\"doc\":", (doc));
            }
            out.push('}');
        }
        if !first_file {
            out.push_str("]}");
        }
        out.push_str("]}\n");
        return Ok((out, scoped_bytes));
    }

    let mut out = String::with_capacity(cands.len() * 88 + 32);
    let mut cur_fid = u32::MAX;
    for c in &cands {
        if c.fid != cur_fid {
            if cur_fid != u32::MAX {
                out.push('\n');
            }
            cur_fid = c.fid;
            let _ = writeln!(out, "{}:", disp(c.rel_path, tty));
        }
        let s = &c.sym;
        let (scope, sig) = (idx.str_span(s.scope)?, idx.str_span(s.sig)?);
        let (route, doc) = (idx.str_span(s.route)?, idx.str_span(s.doc)?);
        let indent = if scope.is_empty() { "  " } else { "    " };
        let _ = write!(out, "{indent}{:>4}: ", s.decl_line);
        if !route.is_empty() {
            let _ = write!(out, "[{}] ", disp(route, tty));
        }
        if !scope.is_empty() && !sig_has_scope_prefix(sig, scope) {
            let _ = write!(out, "{}.", disp(scope, tty));
        }
        let _ = write!(out, "{}", disp(sig, tty));
        if !doc.is_empty() && opts.token_budget.is_none_or(|b| b >= 800) {
            let short_doc = if doc.len() > 72 {
                let mut cut = 72;
                while !doc.is_char_boundary(cut) {
                    cut -= 1;
                }
                &doc[..cut]
            } else {
                doc
            };
            let _ = write!(out, "  // {}", disp(short_doc, tty));
        }
        out.push('\n');
    }
    Ok((out, scoped_bytes))
}

// ==================== 2. DEF ====================

pub struct DefMatch {
    pub sym_id: u32,
    pub sym: DiskSym,
    pub file: DiskFile,
    pub score: i32,
}

pub fn find_ranked_defs(
    idx: &MappedIndex,
    query: &str,
) -> Result<Vec<DefMatch>, IndexCorruptError> {
    let (path_opt, qual_opt, base_name) = parse_qualified_or_path_query(query);
    let mut ids = Vec::with_capacity(8);
    idx.lookup_syms_by_name(base_name, &mut ids)?;

    let mut matches = Vec::with_capacity(ids.len());
    for sid in ids {
        let sym = idx.sym(sid)?;
        let file = idx.file(sym.file_id)?;
        let scope = strip_raw_ident(idx.str_span(sym.scope)?);
        let path = idx.str_span(file.path)?;

        if let Some(pf) = path_opt
            && !path_matches_filter(path, pf)
        {
            continue;
        }

        let mut score = sym.rank_score as i32;
        if path_opt.is_some() {
            score += 1000;
        }
        if let Some(q) = qual_opt {
            if scope == q {
                score += 1000;
            } else if scope.eq_ignore_ascii_case(q) || (scope.is_empty() && path_seg_match(path, q))
            {
                score += 400;
            } else {
                continue;
            }
        }
        if (sym.flags & SYM_FLAG_REEXPORT) != 0 {
            score -= 200;
        }
        if (sym.flags & SYM_FLAG_PROTOTYPE) != 0 {
            score -= 180;
        }
        if (sym.flags & SYM_FLAG_TEST) != 0 {
            score -= 250;
        }
        matches.push(DefMatch { sym_id: sid, sym, file, score });
    }
    matches.sort_unstable_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.sym.file_id.cmp(&b.sym.file_id))
            .then_with(|| a.sym.decl_line.cmp(&b.sym.decl_line))
    });
    Ok(matches)
}

pub fn run_def(
    idx: &MappedIndex,
    symbol: &str,
    json: bool,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_def_ext(idx, symbol, false, u64::MAX, None, json, tty)
}

pub(crate) fn run_def_ext(
    idx: &MappedIndex,
    symbol: &str,
    no_tests: bool,
    lang_mask: u64,
    limit: Option<usize>,
    json: bool,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    let mut defs = find_ranked_defs(idx, symbol)?;
    if no_tests || lang_mask != u64::MAX {
        defs.retain(|d| {
            file_matches_lang(&d.file, lang_mask)
                && (!no_tests
                    || ((d.sym.flags & SYM_FLAG_TEST) == 0 && (d.file.flags & FILE_FLAG_TEST) == 0))
        });
    }
    if let Some(lim) = limit {
        defs.truncate(lim);
    }
    if defs.is_empty() {
        return Ok((
            if json { "{\"definitions\":[]}\n".to_string() } else { String::new() },
            false,
        ));
    }

    if json {
        let mut out = String::with_capacity(defs.len() * 140 + 32);
        out.push_str("{\"definitions\":[");
        for (i, d) in defs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let (path, name) = (idx.str_span(d.file.path)?, idx.str_span(d.sym.name)?);
            let (scope, sig, doc) =
                (idx.str_span(d.sym.scope)?, idx.str_span(d.sym.sig)?, idx.str_span(d.sym.doc)?);
            jput!(
                &mut out,
                "{\"path\":",
                (path),
                [
                    ",\"line\":{},\"end_line\":{},\"kind\":\"{}\",\"name\":",
                    d.sym.decl_line,
                    d.sym.end_line,
                    d.sym.sym_kind().label()
                ],
                (name),
                [
                    ",\"exported\":{},\"test\":{},\"reexport\":{},\"prototype\":{}",
                    (d.sym.flags & SYM_FLAG_EXPORTED) != 0,
                    (d.sym.flags & SYM_FLAG_TEST) != 0,
                    (d.sym.flags & SYM_FLAG_REEXPORT) != 0,
                    (d.sym.flags & SYM_FLAG_PROTOTYPE) != 0
                ]
            );
            if !scope.is_empty() {
                jput!(&mut out, ",\"scope\":", (scope));
            }
            jput!(&mut out, ",\"sig\":", (sig));
            if !doc.is_empty() {
                jput!(&mut out, ",\"doc\":", (doc));
            }
            out.push('}');
        }
        out.push_str("]}\n");
        return Ok((out, true));
    }

    let mut out = String::with_capacity(defs.len() * 96);
    for d in &defs {
        let (path, scope) = (idx.str_span(d.file.path)?, idx.str_span(d.sym.scope)?);
        let (sig, doc) = (idx.str_span(d.sym.sig)?, idx.str_span(d.sym.doc)?);
        let mut tag_str = String::new();
        if (d.sym.flags & SYM_FLAG_REEXPORT) != 0 {
            tag_str.push_str(" [re-export]");
        } else if (d.sym.flags & SYM_FLAG_PROTOTYPE) != 0 {
            tag_str.push_str(" [decl]");
        }
        if (d.sym.flags & SYM_FLAG_TEST) != 0 {
            tag_str.push_str(" [test]");
        }
        let qual_pfx = if !scope.is_empty() && !sig_has_scope_prefix(sig, scope) {
            format!("{}.", disp(scope, tty))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{}:{}-{}\t[{}]{}\t{}{}",
            disp(path, tty),
            d.sym.decl_line,
            d.sym.end_line,
            d.sym.sym_kind().label(),
            tag_str,
            qual_pfx,
            disp(sig, tty)
        );
        if !doc.is_empty() {
            let _ = writeln!(out, "  // {}", disp(doc, tty));
        }
    }
    Ok((out, true))
}

// ==================== 3. REFS ====================

/// Returns `true` ONLY when a call site's qualifier `r_qual` provably belongs to a competing
/// static/class scope rather than a local instance receiver (`svc.settle_invoice(...)`!).
#[inline]
fn is_conflicting_call_qualifier(
    sym_name: &str,
    req_scope: &str,
    r_qual: &str,
    r_flags: u8,
    known_scopes: &[String],
) -> bool {
    if req_scope.is_empty() || r_qual.is_empty() || r_qual == req_scope {
        return false;
    }
    // `OtherType::method(...)` (`::` operator) is always an explicit type/module scope
    if (r_flags & REF_FLAG_STATIC_PATH) != 0 {
        return true;
    }
    // Uppercase receiver (`OtherClass.method(...)`) or a known competing scope for `sym_name`
    if r_qual.as_bytes()[0].is_ascii_uppercase() || known_scopes.iter().any(|s| s == r_qual) {
        return true;
    }
    // For ultra-ubiquitous collection method names with competing scopes, stay conservative
    let has_other_scope = known_scopes.iter().any(|s| !s.is_empty() && s != req_scope);
    has_other_scope
        && matches!(
            sym_name,
            "get" | "set" | "clone" | "from" | "into" | "len" | "push" | "iter" | "open" | "new"
        )
}

pub fn run_refs(
    idx: &MappedIndex,
    opts: &RefsOpts,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_refs_ext(idx, opts, u64::MAX, None, tty)
}

pub(crate) fn run_refs_ext(
    idx: &MappedIndex,
    opts: &RefsOpts,
    lang_mask: u64,
    limit: Option<usize>,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    let (path_opt, qual_opt, base_name) = parse_qualified_or_path_query(&opts.symbol);
    let mut defs = find_ranked_defs(idx, &opts.symbol)?;
    if lang_mask != u64::MAX {
        defs.retain(|d| file_matches_lang(&d.file, lang_mask));
    }
    let path_exists_when_empty = if let Some(pf) = path_opt
        && defs.is_empty()
    {
        let mut any_file = false;
        for df in idx.all_files()? {
            if path_matches_filter(idx.str_span(df.path)?, pf) {
                any_file = true;
                break;
            }
        }
        any_file
    } else {
        true
    };

    let mut ref_ids = Vec::with_capacity(32);
    if path_exists_when_empty {
        idx.lookup_refs_by_name(base_name, &mut ref_ids)?;
    }

    let inferred_scope: Option<String> = if let Some(q) = qual_opt {
        Some(q.to_string())
    } else if path_opt.is_some() && !defs.is_empty() {
        let first_sc = strip_raw_ident(idx.str_span(defs[0].sym.scope)?);
        let mut uniform = !first_sc.is_empty();
        for d in &defs[1..] {
            if strip_raw_ident(idx.str_span(d.sym.scope)?) != first_sc {
                uniform = false;
                break;
            }
        }
        uniform.then(|| first_sc.to_string())
    } else {
        None
    };

    let known_scopes: Vec<String> = if inferred_scope.is_some() {
        let mut sids = Vec::with_capacity(8);
        idx.lookup_syms_by_name(base_name, &mut sids)?;
        let mut scs = Vec::with_capacity(sids.len());
        for sid in sids {
            let sc = strip_raw_ident(idx.str_span(idx.sym(sid)?.scope)?);
            if !sc.is_empty() && !scs.iter().any(|x| x == sc) {
                scs.push(sc.to_string());
            }
        }
        scs
    } else {
        Vec::new()
    };

    struct RefRow<'a> {
        path: &'a str,
        line: u32,
        enclosing_scope: &'a str,
        enclosing: &'a str,
        qualifier: &'a str,
        kind: RefKind,
    }

    let (mut impls, mut reexports) = (Vec::new(), Vec::new());
    let (mut callers_prod, mut callers_test) = (Vec::new(), Vec::new());

    for rid in ref_ids {
        let r = idx.rref(rid)?;
        let is_test = (r.flags() & REF_FLAG_TEST) != 0;
        if opts.no_tests && is_test {
            continue;
        }
        let rf = idx.file(r.file_id)?;
        if !file_matches_lang(&rf, lang_mask) {
            continue;
        }
        let qual = strip_raw_ident(idx.str_span(r.qualifier())?);
        if let Some(ref q) = inferred_scope
            && r.ref_kind() == RefKind::Call
            && is_conflicting_call_qualifier(base_name, q, qual, r.flags(), &known_scopes)
        {
            continue;
        }
        let path = idx.str_span(rf.path)?;
        let (enclosing_scope, enclosing) = if r.enclosing_sym != u32::MAX {
            let es = idx.sym(r.enclosing_sym)?;
            (idx.str_span(es.scope)?, idx.str_span(es.name)?)
        } else {
            ("", "<top>")
        };
        let row = RefRow {
            path,
            line: r.line(),
            enclosing_scope,
            enclosing,
            qualifier: qual,
            kind: r.ref_kind(),
        };
        match row.kind {
            RefKind::Impl | RefKind::Extends => impls.push(row),
            RefKind::ReExport => reexports.push(row),
            RefKind::Call | RefKind::TypeRef | RefKind::Import => {
                if is_test {
                    callers_test.push(row);
                } else {
                    callers_prod.push(row);
                }
            }
        }
    }

    let any_filter = opts.callers_only || opts.impls_only;
    let show_defs = !any_filter;
    let show_impls = !any_filter || opts.impls_only;
    let show_callers = !any_filter || opts.callers_only;

    let mut visible_defs: Vec<&DefMatch> =
        defs.iter().filter(|d| !opts.no_tests || (d.sym.flags & SYM_FLAG_TEST) == 0).collect();

    if let Some(mut rem_items) = limit {
        let take_cap = |len: usize, rem: &mut usize| -> usize {
            let n = len.min(*rem);
            *rem -= n;
            n
        };
        if show_defs {
            let n = take_cap(visible_defs.len(), &mut rem_items);
            visible_defs.truncate(n);
        }
        if show_impls {
            let n = take_cap(impls.len(), &mut rem_items);
            impls.truncate(n);
        }
        if show_defs {
            let n = take_cap(reexports.len(), &mut rem_items);
            reexports.truncate(n);
        }
        if show_callers {
            let n = take_cap(callers_prod.len(), &mut rem_items);
            callers_prod.truncate(n);
            if !opts.no_tests {
                let nt = take_cap(callers_test.len(), &mut rem_items);
                callers_test.truncate(nt);
            }
        }
    }

    let found_any = (show_defs && (!visible_defs.is_empty() || !reexports.is_empty()))
        || (show_impls && !impls.is_empty())
        || (show_callers
            && (!callers_prod.is_empty() || (!opts.no_tests && !callers_test.is_empty())));

    if opts.json {
        let write_callers_json = |out: &mut String, rows: &[RefRow<'_>]| {
            for (i, r) in rows.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let enc_full: std::borrow::Cow<'_, str> = if r.enclosing_scope.is_empty() {
                    std::borrow::Cow::Borrowed(r.enclosing)
                } else {
                    std::borrow::Cow::Owned(format!("{}::{}", r.enclosing_scope, r.enclosing))
                };
                jput!(
                    out,
                    "{\"path\":",
                    (r.path),
                    [",\"line\":{},\"enclosing\":", r.line],
                    (enc_full.as_ref()),
                    "}"
                );
            }
        };

        let mut out = String::with_capacity(512);
        out.push_str("{\"definitions\":[");
        if show_defs {
            for (i, d) in visible_defs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let (path, sig) = (idx.str_span(d.file.path)?, idx.str_span(d.sym.sig)?);
                jput!(
                    &mut out,
                    "{\"path\":",
                    (path),
                    [
                        ",\"line\":{},\"kind\":\"{}\",\"sig\":",
                        d.sym.decl_line,
                        d.sym.sym_kind().label()
                    ],
                    (sig),
                    "}"
                );
            }
        }
        out.push_str("],\"reexports\":[");
        if show_defs {
            for (i, r) in reexports.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jput!(&mut out, "{\"path\":", (r.path), [",\"line\":{}}}", r.line]);
            }
        }
        out.push_str("],\"implementations\":[");
        if show_impls {
            for (i, r) in impls.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jput!(
                    &mut out,
                    "{\"path\":",
                    (r.path),
                    [",\"line\":{},\"kind\":\"{}\",\"type\":", r.line, r.kind.label()],
                    (r.qualifier),
                    "}"
                );
            }
        }
        out.push_str("],\"callers_prod\":[");
        if show_callers {
            write_callers_json(&mut out, &callers_prod);
        }
        out.push_str("],\"callers_tests\":[");
        if show_callers && !opts.no_tests {
            write_callers_json(&mut out, &callers_test);
        }
        out.push_str("]}\n");
        return Ok((out, found_any));
    }

    let write_callers_text = |out: &mut String, label: &str, rows: &[RefRow<'_>]| {
        if !rows.is_empty() {
            let _ = writeln!(out, "Callers ({label}, {}):", rows.len());
            for r in rows {
                if r.enclosing_scope.is_empty() {
                    let _ = writeln!(
                        out,
                        "  {}:{}\tin {}",
                        disp(r.path, tty),
                        r.line,
                        disp(r.enclosing, tty)
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  {}:{}\tin {}::{}",
                        disp(r.path, tty),
                        r.line,
                        disp(r.enclosing_scope, tty),
                        disp(r.enclosing, tty)
                    );
                }
            }
        }
    };

    let mut out = String::with_capacity(512);
    if show_defs && !visible_defs.is_empty() {
        out.push_str("Definitions:\n");
        for d in &visible_defs {
            let (path, sig) = (idx.str_span(d.file.path)?, idx.str_span(d.sym.sig)?);
            let _ = writeln!(
                out,
                "  {}:{}\t[{}]\t{}",
                disp(path, tty),
                d.sym.decl_line,
                d.sym.sym_kind().label(),
                disp(sig, tty)
            );
        }
    }
    if show_impls && !impls.is_empty() {
        let _ = writeln!(out, "Implementations ({}):", impls.len());
        for r in &impls {
            let _ = writeln!(
                out,
                "  {}:{}\t[{}]\t{}",
                disp(r.path, tty),
                r.line,
                r.kind.label(),
                disp(if r.qualifier.is_empty() { r.enclosing } else { r.qualifier }, tty)
            );
        }
    }
    if show_defs && !reexports.is_empty() {
        let _ = writeln!(out, "Re-exports ({}):", reexports.len());
        for r in &reexports {
            let _ = writeln!(out, "  {}:{}", disp(r.path, tty), r.line);
        }
    }
    if show_callers {
        write_callers_text(&mut out, "prod", &callers_prod);
        if !opts.no_tests {
            write_callers_text(&mut out, "tests", &callers_test);
        }
    }
    Ok((out, found_any))
}

// ==================== 4. IMPACT ====================

#[inline]
fn rel_has_path_suffix(rel: &str, suffix: &str) -> bool {
    rel.len() > suffix.len()
        && rel.ends_with(suffix)
        && rel.as_bytes()[rel.len() - suffix.len() - 1] == b'/'
}

fn normalize_user_rel_path(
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
    let root_rel = raw.trim_start_matches("./").replace('\\', "/");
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
        let (norm, wd_cand) = normalize_user_rel_path(ws_root, work_dir, fpart);
        if let Some(ref wdc) = wd_cand
            && !wdc.is_empty()
            && idx.find_exact_file_id(wdc).ok().flatten().is_some()
        {
            return format!("{wdc}:{rhs}");
        }
        if !norm.is_empty() {
            return format!("{norm}:{rhs}");
        }
    }
    q.to_string()
}

fn looks_like_file_path(s: &str) -> bool {
    s.contains('/') || s.contains('\\') || crate::model::Lang::from_path(Path::new(s)).is_some()
}

fn resolve_query_file_ids(
    ws_root: &Path,
    idx: &MappedIndex,
    work_dir: Option<&Path>,
    raw: &str,
) -> Result<Vec<u32>, IndexCorruptError> {
    let (norm, wd_cand) = normalize_user_rel_path(ws_root, work_dir, raw);
    if let Some(ref wdc) = wd_cand
        && let Some(fid) = idx.find_exact_file_id(wdc)?
    {
        return Ok(vec![fid]);
    }
    if let Some(fid) = idx.find_exact_file_id(&norm)? {
        return Ok(vec![fid]);
    }
    if !looks_like_file_path(raw) {
        return Ok(Vec::new());
    }
    let wd_pfx = wd_prefix_slash(ws_root, work_dir);
    let (mut matched, mut fallback) = (Vec::new(), Vec::new());
    for (fid, df) in idx.all_files()?.iter().enumerate() {
        let rel = idx.str_span(df.path)?;
        if rel_has_path_suffix(rel, &norm) {
            if wd_pfx.as_deref().is_some_and(|pfx| rel.starts_with(pfx)) {
                matched.push(fid as u32);
            } else {
                fallback.push(fid as u32);
            }
        }
    }
    Ok(if matched.is_empty() { fallback } else { matched })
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
                seed_sym_names.push(if let Some(q) = q_opt {
                    format!("{q}::{bname}")
                } else {
                    bname.to_string()
                });
            } else {
                let (_, q_opt, bname) = parse_qualified_or_path_query(tgt);
                if q_opt.is_none() {
                    let mut probe = Vec::new();
                    idx.lookup_refs_by_name(bname, &mut probe)?;
                    if !probe.is_empty() {
                        seed_sym_names.push(bname.to_string());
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
                if r.ref_kind() == RefKind::Call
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
                    // Check if call is inside the same type's impl block; otherwise skip ambiguous bare call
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

    let mut prod_files: Vec<(usize, &str)> = Vec::new();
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
            prod_files.push((d, p));
        }
    }
    for (_, p, _, _, is_test) in &caller_hits {
        if *is_test {
            test_files.insert(p.clone());
        }
    }
    prod_files.sort_unstable();
    let mut sorted_tests: Vec<String> = test_files.into_iter().collect();
    sorted_tests.sort_unstable();

    // Deduplicate callers across hops (keeping minimum `hop` when `(path, line, symbol)` matches at multiple depths!),
    // then sort by `(hop, path, line)` for crisp blast-radius order.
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

    if opts.json {
        let mut out = String::with_capacity(512);
        out.push_str("{\"impacted_callers\":[");
        let mut first = true;
        for (hop, p, ln, fn_n, is_t) in &caller_hits {
            if *is_t {
                continue;
            }
            if !first {
                out.push(',');
            }
            first = false;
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
    let prod_callers: Vec<_> = caller_hits.iter().filter(|c| !c.4).collect();
    if !prod_callers.is_empty() {
        let _ = writeln!(out, "Transitive Callers ({}):", prod_callers.len());
        for (hop, p, ln, fn_n, _) in prod_callers {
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
    if out.is_empty() {
        out.push_str("No downstream callers or importers found (leaf target).\n");
    }
    Ok((out, true))
}

// ==================== 5. SLICE ====================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SliceLineSel {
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

fn parse_line_selector(sel: &str) -> Option<SliceLineSel> {
    let t = sel.trim();
    if let Ok(n) = strip_line_prefix(t).parse::<u32>() {
        return Some(if n == 0 { SliceLineSel::ZeroInvalid } else { SliceLineSel::Single(n) });
    }
    if let Some((a, b)) =
        t.split_once("..=").or_else(|| t.split_once("..")).or_else(|| t.split_once('-'))
        && let (Ok(la), Ok(lb)) =
            (strip_line_prefix(a).parse::<u32>(), strip_line_prefix(b).parse::<u32>())
    {
        return Some(if la == 0 || lb == 0 {
            SliceLineSel::ZeroInvalid
        } else {
            SliceLineSel::Range(la, lb.max(la))
        });
    }
    if let Some((a, b)) = t.split_once(':')
        && let (Ok(la), Ok(lb)) =
            (strip_line_prefix(a).parse::<u32>(), strip_line_prefix(b).parse::<u32>())
    {
        return Some(if la == 0 || lb == 0 {
            SliceLineSel::ZeroInvalid
        } else if lb >= la {
            SliceLineSel::Range(la, lb)
        } else {
            SliceLineSel::Single(la)
        });
    }
    None
}

pub fn parse_slice_spec(spec: &str) -> Option<(&str, &str)> {
    // Split at the FIRST `:` after any Windows drive prefix (`C:\foo\bar.rs:Sym`), so
    // `src/lib.rs:Type::method` and `src/lib.rs::Type::method` preserve `Type::method` intact!
    // Also supports GitHub/editor `file#L10-L20` / `file#L10` anchor syntax without splitting `r#ident`.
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
        return (!file_part.is_empty() && !sel.is_empty()).then_some((file_part, sel));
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

fn slice_miss(json: bool) -> (String, bool) {
    if json { ("{\"found\":false}\n".to_string(), false) } else { (String::new(), false) }
}

fn resolve_existing_rel_path(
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
            // Prefer real implementation body over 1-line TS overloads / C prototypes!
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

    if let Some((raw_file, selector)) = parsed_spec {
        let fids = resolve_query_file_ids(&ws.root, idx, work_dir, raw_file)?;
        if !fids.is_empty() {
            match parse_line_selector(selector) {
                Some(SliceLineSel::ZeroInvalid) => return Ok(slice_miss(json)),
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
                    let Some((fid, si)) = found else {
                        return Ok(slice_miss(json));
                    };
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
                }
            }
        } else if let Some(non_idx_rel) =
            resolve_existing_rel_path(&ws.root, &rh, work_dir, raw_file)
        {
            match parse_line_selector(selector) {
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
                Some(SliceLineSel::ZeroInvalid) | None => return Ok(slice_miss(json)),
            }
        } else if looks_like_file_path(raw_file) || parse_line_selector(selector).is_some() {
            return Ok(slice_miss(json));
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
        if parsed_spec.is_none()
            && explicit_path_hint
            && let Some(existing_rel) = resolve_existing_rel_path(&ws.root, &rh, work_dir, spec)
        {
            target_slice = Some(make_bare_file_slice(existing_rel)?);
        } else if let Some(dm) = find_ranked_defs(idx, spec)?.into_iter().next() {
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
            return Ok(slice_miss(json));
        }
    }

    let Some(resolved) = target_slice else {
        return Ok(slice_miss(json));
    };

    let (rel_path_ref, start_ln, end_ln, explicit_line_req, is_non_indexed) = match &resolved {
        ResolvedSlice::Indexed { rel_path, start_ln, end_ln, explicit_line_req, .. } => {
            (*rel_path, *start_ln, *end_ln, *explicit_line_req, false)
        }
        ResolvedSlice::NonIndexed { rel_path, start_ln, end_ln, explicit_line_req } => {
            (rel_path.as_str(), *start_ln, *end_ln, *explicit_line_req, true)
        }
    };

    // Read current file bytes safely via workspace `RootDirHandle` (`openat2` / `O_NOFOLLOW`)
    let mut src_buf = Vec::new();
    if rh.read_rel_bounded_into(rel_path_ref, MAX_SOURCE_FILE_BYTES, &mut src_buf).is_err()
        || src_buf.is_empty()
        || (is_non_indexed && src_buf[..src_buf.len().min(8192)].contains(&0))
    {
        return Ok(slice_miss(json));
    }
    let mut line_offs = Vec::new();
    build_line_offsets(&src_buf, active_tier(), &mut line_offs);
    if line_offs.is_empty() {
        return Ok(slice_miss(json));
    }
    let actual_lines = if src_buf.ends_with(b"\n") && line_offs.len() > 1 {
        (line_offs.len() - 1) as u32
    } else {
        line_offs.len() as u32
    };
    if explicit_line_req.is_some_and(|req| req > actual_lines) {
        return Ok(slice_miss(json));
    }
    let s_ln = start_ln.saturating_sub(pad_before).max(1).clamp(1, actual_lines);
    let e_ln = end_ln.saturating_add(pad_after).clamp(s_ln, actual_lines);
    let byte_s = line_offs[(s_ln - 1) as usize] as usize;
    let byte_e = line_offs.get(e_ln as usize).map_or(src_buf.len(), |&off| off as usize);
    let raw_slice = String::from_utf8_lossy(&src_buf[byte_s..byte_e]);

    // Collect same-file helper signature stubs called by `matched_sym_idx`!
    let mut helper_stubs: Vec<(u32, SymKind, &str)> = Vec::new();
    if let ResolvedSlice::Indexed { df, syms, matched_sym_idx: Some(si), .. } = &resolved {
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
        return Ok((out, true));
    }

    let mut out = String::with_capacity(raw_slice.len() + 256);
    let _ = writeln!(out, "// {}:{}-{}", disp(rel_path_ref, tty), s_ln, e_ln);
    for (idx_ln, line_str) in raw_slice.lines().enumerate() {
        let ln_no = s_ln + (idx_ln as u32);
        let _ = writeln!(out, "{ln_no:>4} | {}", disp(line_str, tty));
    }
    if !helper_stubs.is_empty() {
        out.push_str("\n// Same-file referenced helper signatures:\n");
        for (ln, _, sig) in &helper_stubs {
            let _ = writeln!(out, "//   line {ln}: {}", disp(sig, tty));
        }
    }
    Ok((out, true))
}
