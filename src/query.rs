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
    sys::{MAX_SOURCE_FILE_BYTES, json_escape, sanitize_tty_str},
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

fn split_qualified_query(q: &str) -> (Option<&str>, &str) {
    if let Some((lhs, rhs)) = q.rsplit_once("::")
        && !lhs.is_empty()
        && !rhs.is_empty()
    {
        let last_seg = lhs.rsplit("::").next().unwrap_or(lhs);
        return (Some(last_seg), rhs);
    }
    if let Some((lhs, rhs)) = q.rsplit_once('.')
        && !lhs.is_empty()
        && !rhs.is_empty()
        && !rhs.contains('/')
    {
        let last_seg = lhs.rsplit('.').next().unwrap_or(lhs);
        return (Some(last_seg), rhs);
    }
    (None, q)
}

// ==================== 1. OUTLINE ====================

pub fn run_outline(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &OutlineOpts,
    tty: bool,
) -> Result<String, IndexCorruptError> {
    let total_files = idx.trailer.files.count as usize;
    // Fast path: reuse precomputed `FILE_FLAG_DIRTY` bit on `DiskFile` (ZERO RAM & ZERO I/O!)
    // unless `.git/index` was modified strictly AFTER `idx.trailer.created_unix_sec` (e.g. `git add`/`commit`).
    let git_idx = if opts.token_budget.is_some()
        && let Some(gd) = &ws.git_dir
        && crate::sys::stat_nofollow(&gd.join("index"))
            .is_ok_and(|m| m.mtime_sec > idx.trailer.created_unix_sec)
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
    let mut eligible_files: Vec<(u32, DiskFile, &str, u64)> =
        Vec::with_capacity(total_files.min(4096));
    let mut push_if_eligible = |fid: u32, df: DiskFile| -> Result<bool, IndexCorruptError> {
        if defer_path_str {
            if df.sym_count == 0 {
                return Ok(true);
            }
            let is_dirty = (df.flags & FILE_FLAG_DIRTY) != 0;
            let diff_mult: u64 = if is_dirty { 300 } else { 100 };
            let test_div: u64 = if (df.flags & FILE_FLAG_TEST) != 0 { 4 } else { 1 };
            let file_upper = ((df.pagerank_milli as u64).max(50) * diff_mult) / test_div;
            eligible_files.push((fid, df, "", file_upper));
            return Ok(true);
        }
        let rel = idx.str_span(df.path)?;
        if !scope_norm.is_empty() && !rel.starts_with(scope_norm) {
            return Ok(false);
        }
        if df.sym_count == 0 {
            return Ok(true);
        }
        if !scope_norm.is_empty()
            && rel != scope_norm
            && !rel.strip_prefix(scope_norm).is_some_and(|r| r.starts_with('/'))
        {
            return Ok(true);
        }
        if let Some(md) = opts.max_depth {
            let sub = if scope_norm.is_empty() {
                rel
            } else {
                rel.strip_prefix(scope_norm).unwrap_or(rel).trim_start_matches('/')
            };
            let slash_cnt = sub.bytes().filter(|&b| b == b'/').count();
            if slash_cnt >= md {
                return Ok(true);
            }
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
        let all_files = idx.all_files()?;
        for (fid, &df) in all_files.iter().enumerate() {
            let _ = push_if_eligible(fid as u32, df)?;
        }
    } else {
        let mut lo = 0usize;
        let mut hi = total_files;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let df_mid = idx.file(mid as u32)?;
            let rel = idx.str_span(df_mid.path)?;
            if rel < scope_norm {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        for fid in lo..total_files {
            let df = idx.file(fid as u32)?;
            if !push_if_eligible(fid as u32, df)? {
                break;
            }
        }
    }

    if let Some(budget) = opts.token_budget
        && eligible_files.len() > 1_024
    {
        let keep_files = (budget / 2).clamp(384, 2_048).min(eligible_files.len());
        eligible_files.select_nth_unstable_by(keep_files - 1, |a, b| b.3.cmp(&a.3));
        eligible_files.truncate(keep_files);
    }

    if defer_path_str {
        for entry in &mut eligible_files {
            entry.2 = idx.str_span(entry.1.path)?;
        }
    }

    let mut cands: Vec<CandSym<'_>> = Vec::new();
    for &(fid, ref df, rel, file_upper) in &eligible_files {
        let syms = idx.file_syms(df)?;
        for &s in syms {
            if opts.exported_only && (s.flags & SYM_FLAG_EXPORTED) == 0 {
                continue;
            }
            // Read inline `Span32.len` directly from `DiskSym` without faulting `arena` pages
            // for thousands of symbols that `--budget` will discard!
            let sig_len = s.sig.len as usize;
            let doc_len = s.doc.len as usize;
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

    // Apply `--budget <tokens>` via PageRank + git-diff priority selection, then restore file/line order
    if let Some(budget) = opts.token_budget {
        cands.sort_unstable_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.fid.cmp(&b.fid))
                .then_with(|| a.sym.decl_line.cmp(&b.sym.decl_line))
        });
        let mut used_toks = if opts.json { 4usize } else { 0usize };
        let mut seen_files: HashSet<u32> = HashSet::new();
        let mut kept = Vec::with_capacity(cands.len().min(512));
        for c in cands {
            let file_hdr_toks = if seen_files.contains(&c.fid) {
                0
            } else if opts.json {
                estimate_tokens(c.rel_path) + 12
            } else {
                estimate_tokens(c.rel_path) + 2
            };
            if used_toks + file_hdr_toks + c.est_toks > budget && !kept.is_empty() {
                continue;
            }
            if used_toks + file_hdr_toks + c.est_toks > budget && kept.is_empty() {
                // Always emit at least top symbol if budget > 0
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
        kept.sort_unstable_by(|a, b| {
            a.fid.cmp(&b.fid).then_with(|| a.sym.decl_line.cmp(&b.sym.decl_line))
        });
        cands = kept;
    }

    if opts.json {
        let mut out = String::with_capacity(cands.len() * 128 + 64);
        out.push_str("{\"files\":[");
        let mut cur_fid = u32::MAX;
        let mut first_file = true;
        let mut first_sym = true;
        for c in &cands {
            if c.fid != cur_fid {
                if !first_file {
                    out.push_str("]}");
                }
                if !first_file {
                    out.push(',');
                }
                first_file = false;
                cur_fid = c.fid;
                first_sym = true;
                let df = idx.file(c.fid)?;
                let _ = write!(
                    out,
                    "{{\"path\":\"{}\",\"lang\":\"{}\",\"pagerank\":{},\"symbols\":[",
                    json_escape(c.rel_path),
                    df.lang_enum().as_str(),
                    df.pagerank_milli
                );
            }
            if !first_sym {
                out.push(',');
            }
            first_sym = false;
            let s = &c.sym;
            let name = idx.str_span(s.name)?;
            let scope = idx.str_span(s.scope)?;
            let sig = idx.str_span(s.sig)?;
            let doc = idx.str_span(s.doc)?;
            let route = idx.str_span(s.route)?;
            let _ = write!(
                out,
                "{{\"name\":\"{}\",\"kind\":\"{}\",\"line\":{},\"end_line\":{},\"exported\":{}",
                json_escape(name),
                s.sym_kind().label(),
                s.decl_line,
                s.end_line,
                (s.flags & SYM_FLAG_EXPORTED) != 0
            );
            if !scope.is_empty() {
                let _ = write!(out, ",\"scope\":\"{}\"", json_escape(scope));
            }
            if !route.is_empty() {
                let _ = write!(out, ",\"route\":\"{}\"", json_escape(route));
            }
            let _ = write!(out, ",\"sig\":\"{}\"", json_escape(sig));
            if !doc.is_empty() {
                let _ = write!(out, ",\"doc\":\"{}\"", json_escape(doc));
            }
            out.push('}');
        }
        if !first_file {
            out.push_str("]}");
        }
        out.push_str("]}\n");
        return Ok(out);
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
        let scope = idx.str_span(s.scope)?;
        let sig = idx.str_span(s.sig)?;
        let route = idx.str_span(s.route)?;
        let doc = idx.str_span(s.doc)?;
        let indent = if scope.is_empty() { "  " } else { "    " };
        let _ = write!(out, "{indent}{:>4}: ", s.decl_line);
        if !route.is_empty() {
            let _ = write!(out, "[{}] ", disp(route, tty));
        }
        if !scope.is_empty() && !sig.contains(scope) {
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
    Ok(out)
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
    let (qual_opt, base_name) = split_qualified_query(query.trim());
    let mut ids = Vec::with_capacity(8);
    idx.lookup_syms_by_name(base_name, &mut ids)?;

    let mut matches = Vec::with_capacity(ids.len());
    for sid in ids {
        let sym = idx.sym(sid)?;
        let file = idx.file(sym.file_id)?;
        let scope = idx.str_span(sym.scope)?;
        let path = idx.str_span(file.path)?;

        let mut score = sym.rank_score as i32;
        if let Some(q) = qual_opt {
            let file_stem =
                path.rsplit('/').next().unwrap_or(path).split('.').next().unwrap_or(path);
            let path_seg_match = file_stem.eq_ignore_ascii_case(q)
                || path.split('/').any(|seg| seg.eq_ignore_ascii_case(q));
            if scope == q {
                score += 1000;
            } else if scope.eq_ignore_ascii_case(q) || (scope.is_empty() && path_seg_match) {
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
    let defs = find_ranked_defs(idx, symbol)?;
    if defs.is_empty() {
        if json {
            return Ok(("{\"definitions\":[]}\n".to_string(), false));
        }
        return Ok((String::new(), false));
    }

    if json {
        let mut out = String::with_capacity(defs.len() * 140 + 32);
        out.push_str("{\"definitions\":[");
        for (i, d) in defs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let path = idx.str_span(d.file.path)?;
            let name = idx.str_span(d.sym.name)?;
            let scope = idx.str_span(d.sym.scope)?;
            let sig = idx.str_span(d.sym.sig)?;
            let doc = idx.str_span(d.sym.doc)?;
            let _ = write!(
                out,
                "{{\"path\":\"{}\",\"line\":{},\"end_line\":{},\"kind\":\"{}\",\"name\":\"{}\",\"exported\":{},\"test\":{},\"reexport\":{},\"prototype\":{}",
                json_escape(path),
                d.sym.decl_line,
                d.sym.end_line,
                d.sym.sym_kind().label(),
                json_escape(name),
                (d.sym.flags & SYM_FLAG_EXPORTED) != 0,
                (d.sym.flags & SYM_FLAG_TEST) != 0,
                (d.sym.flags & SYM_FLAG_REEXPORT) != 0,
                (d.sym.flags & SYM_FLAG_PROTOTYPE) != 0,
            );
            if !scope.is_empty() {
                let _ = write!(out, ",\"scope\":\"{}\"", json_escape(scope));
            }
            let _ = write!(out, ",\"sig\":\"{}\"", json_escape(sig));
            if !doc.is_empty() {
                let _ = write!(out, ",\"doc\":\"{}\"", json_escape(doc));
            }
            out.push('}');
        }
        out.push_str("]}\n");
        return Ok((out, true));
    }

    let mut out = String::with_capacity(defs.len() * 96);
    for d in &defs {
        let path = idx.str_span(d.file.path)?;
        let scope = idx.str_span(d.sym.scope)?;
        let sig = idx.str_span(d.sym.sig)?;
        let doc = idx.str_span(d.sym.doc)?;
        let mut tag_str = String::new();
        if (d.sym.flags & SYM_FLAG_REEXPORT) != 0 {
            tag_str.push_str(" [re-export]");
        } else if (d.sym.flags & SYM_FLAG_PROTOTYPE) != 0 {
            tag_str.push_str(" [decl]");
        }
        if (d.sym.flags & SYM_FLAG_TEST) != 0 {
            tag_str.push_str(" [test]");
        }
        let qual_pfx = if !scope.is_empty() && !sig.contains(scope) {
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
    let (qual_opt, base_name) = split_qualified_query(opts.symbol.trim());
    let defs = find_ranked_defs(idx, &opts.symbol)?;
    let mut ref_ids = Vec::with_capacity(32);
    idx.lookup_refs_by_name(base_name, &mut ref_ids)?;
    let known_scopes: Vec<String> = if qual_opt.is_some() {
        let mut sids = Vec::with_capacity(8);
        idx.lookup_syms_by_name(base_name, &mut sids)?;
        let mut scs = Vec::with_capacity(sids.len());
        for sid in sids {
            let ds = idx.sym(sid)?;
            let sc = idx.str_span(ds.scope)?;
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
        enclosing: &'a str,
        qualifier: &'a str,
        kind: RefKind,
    }

    let mut impls: Vec<RefRow<'_>> = Vec::new();
    let mut reexports: Vec<RefRow<'_>> = Vec::new();
    let mut callers_prod: Vec<RefRow<'_>> = Vec::new();
    let mut callers_test: Vec<RefRow<'_>> = Vec::new();

    for rid in ref_ids {
        let r = idx.rref(rid)?;
        let is_test = (r.flags() & REF_FLAG_TEST) != 0;
        if opts.no_tests && is_test {
            continue;
        }
        let qual = idx.str_span(r.qualifier())?;
        if let Some(q) = qual_opt
            && r.ref_kind() == RefKind::Call
            && is_conflicting_call_qualifier(base_name, q, qual, r.flags(), &known_scopes)
        {
            continue;
        }
        let f = idx.file(r.file_id)?;
        let path = idx.str_span(f.path)?;
        let enclosing = if r.enclosing_sym != u32::MAX {
            idx.str_span(idx.sym(r.enclosing_sym)?.name)?
        } else {
            "<top>"
        };
        let row = RefRow { path, line: r.line(), enclosing, qualifier: qual, kind: r.ref_kind() };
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

    let visible_defs: Vec<&DefMatch> =
        defs.iter().filter(|d| !opts.no_tests || (d.sym.flags & SYM_FLAG_TEST) == 0).collect();

    let found_any = (show_defs && (!visible_defs.is_empty() || !reexports.is_empty()))
        || (show_impls && !impls.is_empty())
        || (show_callers
            && (!callers_prod.is_empty() || (!opts.no_tests && !callers_test.is_empty())));

    if opts.json {
        let mut out = String::with_capacity(512);
        out.push('{');
        out.push_str("\"definitions\":[");
        if show_defs {
            for (i, d) in visible_defs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let path = idx.str_span(d.file.path)?;
                let sig = idx.str_span(d.sym.sig)?;
                let _ = write!(
                    out,
                    "{{\"path\":\"{}\",\"line\":{},\"kind\":\"{}\",\"sig\":\"{}\"}}",
                    json_escape(path),
                    d.sym.decl_line,
                    d.sym.sym_kind().label(),
                    json_escape(sig)
                );
            }
        }
        out.push_str("],\"reexports\":[");
        if show_defs {
            for (i, r) in reexports.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{{\"path\":\"{}\",\"line\":{}}}", json_escape(r.path), r.line);
            }
        }
        out.push_str("],\"implementations\":[");
        if show_impls {
            for (i, r) in impls.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"path\":\"{}\",\"line\":{},\"kind\":\"{}\",\"type\":\"{}\"}}",
                    json_escape(r.path),
                    r.line,
                    r.kind.label(),
                    json_escape(r.qualifier)
                );
            }
        }
        out.push_str("],\"callers_prod\":[");
        if show_callers {
            for (i, r) in callers_prod.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"path\":\"{}\",\"line\":{},\"enclosing\":\"{}\"}}",
                    json_escape(r.path),
                    r.line,
                    json_escape(r.enclosing)
                );
            }
        }
        out.push_str("],\"callers_tests\":[");
        if show_callers && !opts.no_tests {
            for (i, r) in callers_test.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"path\":\"{}\",\"line\":{},\"enclosing\":\"{}\"}}",
                    json_escape(r.path),
                    r.line,
                    json_escape(r.enclosing)
                );
            }
        }
        out.push_str("]}\n");
        return Ok((out, found_any));
    }

    let mut out = String::with_capacity(512);
    if show_defs && !visible_defs.is_empty() {
        out.push_str("Definitions:\n");
        for d in &visible_defs {
            let path = idx.str_span(d.file.path)?;
            let sig = idx.str_span(d.sym.sig)?;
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
    if show_callers && !callers_prod.is_empty() {
        let _ = writeln!(out, "Callers (prod, {}):", callers_prod.len());
        for r in &callers_prod {
            let _ =
                writeln!(out, "  {}:{}\tin {}", disp(r.path, tty), r.line, disp(r.enclosing, tty));
        }
    }
    if show_callers && !opts.no_tests && !callers_test.is_empty() {
        let _ = writeln!(out, "Callers (tests, {}):", callers_test.len());
        for r in &callers_test {
            let _ =
                writeln!(out, "  {}:{}\tin {}", disp(r.path, tty), r.line, disp(r.enclosing, tty));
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
        let joined = wd.join(raw);
        if let Ok(canon) = std::fs::canonicalize(&joined)
            && let Ok(rel) = canon.strip_prefix(ws_root)
        {
            return Some(rel.to_string_lossy().replace('\\', "/"));
        }
        let canon_wd = std::fs::canonicalize(wd).ok()?;
        let sub = canon_wd.strip_prefix(ws_root).ok()?;
        let sub_s = sub.to_string_lossy().replace('\\', "/");
        if sub_s.is_empty() {
            None
        } else {
            Some(format!("{}/{}", sub_s.trim_matches('/'), root_rel))
        }
    });
    (root_rel, wd_rel)
}

fn wd_prefix_slash(ws_root: &Path, work_dir: Option<&Path>) -> Option<String> {
    let wd = work_dir?;
    let canon = std::fs::canonicalize(wd).ok()?;
    let sub = canon.strip_prefix(ws_root).ok()?;
    let s = sub.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim_matches('/');
    (!trimmed.is_empty()).then(|| format!("{trimmed}/"))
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
        let dirty = git_dirty_paths(ws);
        for drel in &dirty {
            if let Some(fid) = idx.find_exact_file_id(drel)? {
                seed_files.push(fid);
                let df = idx.file(fid)?;
                for s in idx.file_syms(&df)? {
                    if (s.flags & SYM_FLAG_EXPORTED) != 0 {
                        let sc = idx.str_span(s.scope)?;
                        let nm = idx.str_span(s.name)?;
                        if sc.is_empty() {
                            seed_sym_names.push(nm.to_string());
                        } else {
                            seed_sym_names.push(format!("{sc}::{nm}"));
                        }
                    }
                }
            }
        }
    }

    if let Some(tgt) = &opts.target {
        let (norm, wd_cand) = normalize_user_rel_path(&ws.root, work_dir, tgt);
        let mut matched_fids: Vec<u32> = Vec::new();
        if let Some(ref wdc) = wd_cand
            && let Some(fid) = idx.find_exact_file_id(wdc)?
        {
            matched_fids.push(fid);
        } else if let Some(fid) = idx.find_exact_file_id(&norm)? {
            matched_fids.push(fid);
        } else if looks_like_file_path(tgt) {
            let wd_pfx = wd_prefix_slash(&ws.root, work_dir);
            let all_files = idx.all_files()?;
            let mut fallback_fids: Vec<u32> = Vec::new();
            for (fid, df) in all_files.iter().enumerate() {
                let rel = idx.str_span(df.path)?;
                if rel_has_path_suffix(rel, &norm) {
                    if wd_pfx.as_deref().is_some_and(|pfx| rel.starts_with(pfx)) {
                        matched_fids.push(fid as u32);
                    } else {
                        fallback_fids.push(fid as u32);
                    }
                }
            }
            if matched_fids.is_empty() {
                matched_fids = fallback_fids;
            }
        }
        if !matched_fids.is_empty() {
            for fid in matched_fids {
                seed_files.push(fid);
                let df = idx.file(fid)?;
                for s in idx.file_syms(&df)? {
                    if (s.flags & SYM_FLAG_EXPORTED) != 0 {
                        let sc = idx.str_span(s.scope)?;
                        let nm = idx.str_span(s.name)?;
                        if sc.is_empty() {
                            seed_sym_names.push(nm.to_string());
                        } else {
                            seed_sym_names.push(format!("{sc}::{nm}"));
                        }
                    }
                }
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
                seed_sym_names.push(tgt.trim().to_string());
            } else {
                let (q_opt, bname) = split_qualified_query(tgt.trim());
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
        if opts.git_diff && opts.target.is_none() {
            let clean_out = if opts.json {
                "{\"impacted_callers\":[],\"impacted_files\":[],\"reexports\":[],\"tests\":[]}\n"
                    .to_string()
            } else {
                "No uncommitted git changes found.\n".to_string()
            };
            return Ok((clean_out, true));
        }
        let empty = if opts.json {
            "{\"impacted_callers\":[],\"impacted_files\":[],\"reexports\":[],\"tests\":[]}\n"
                .to_string()
        } else {
            String::new()
        };
        return Ok((empty, false));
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
                if (ds.flags & SYM_FLAG_PROTOTYPE) != 0 {
                    continue;
                }
                let dsc = idx.str_span(ds.scope)?;
                if !scs.iter().any(|x| x == dsc) {
                    scs.push(dsc.to_string());
                }
            }
            sym_lookup_cache.insert(sym_name.clone(), (rids, scs));
        }
        let (rids, known_scopes) = sym_lookup_cache.get(&sym_name).unwrap();
        let has_other_scope = !req_scope.is_empty() && known_scopes.iter().any(|s| s != &req_scope);
        let is_ambiguous_method = !req_scope.is_empty()
            && (has_other_scope
                || matches!(
                    sym_name.as_str(),
                    "new"
                        | "default"
                        | "open"
                        | "from"
                        | "into"
                        | "clone"
                        | "build"
                        | "run"
                        | "get"
                        | "set"
                ));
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
                    let same_scope = if r.enclosing_sym != u32::MAX {
                        idx.str_span(idx.sym(r.enclosing_sym)?.scope)? == req_scope
                    } else {
                        false
                    };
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
        let should_seed = match file_depth.get(&rfid) {
            None => true,
            Some(&prev_d) => re_d < prev_d,
        };
        if should_seed {
            file_depth.insert(rfid, re_d);
            if re_d < opts.max_depth {
                fq.push_back((rfid, re_d));
            }
        }
    }
    while let Some((fid, d)) = fq.pop_front() {
        if d >= opts.max_depth {
            continue;
        }
        if file_depth.get(&fid).is_some_and(|&cur_d| d > cur_d) {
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
            let _ = write!(
                out,
                "{{\"hop\":{hop},\"path\":\"{}\",\"line\":{ln},\"symbol\":\"{}\"}}",
                json_escape(p),
                json_escape(fn_n)
            );
        }
        out.push_str("],\"impacted_files\":[");
        for (i, (hop, p)) in prod_files.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{{\"hop\":{hop},\"path\":\"{}\"}}", json_escape(p));
        }
        out.push_str("],\"reexports\":[");
        for (i, (p, ln, sym)) in reexport_hits.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"path\":\"{}\",\"line\":{ln},\"symbol\":\"{}\"}}",
                json_escape(p),
                json_escape(sym)
            );
        }
        out.push_str("],\"tests\":[");
        for (i, tp) in sorted_tests.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{}\"", json_escape(tp));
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

pub fn parse_slice_spec(spec: &str) -> Option<(&str, &str)> {
    // Split at the FIRST `:` after any Windows drive prefix (`C:\foo\bar.rs:Sym`), so
    // `src/lib.rs:Type::method` and `src/lib.rs::Type::method` preserve `Type::method` intact!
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
    let rel_colon = spec[start..].find(':')?;
    let colon_pos = start + rel_colon;
    let file_part = &spec[..colon_pos];
    let sel = spec[colon_pos + 1..].trim_start_matches(':');
    if file_part.is_empty() || sel.is_empty() {
        return None;
    }
    Some((file_part, sel))
}

fn looks_like_file_path(s: &str) -> bool {
    s.contains('/') || s.contains('\\') || crate::model::Lang::from_path(Path::new(s)).is_some()
}

fn slice_miss(json: bool) -> (String, bool) {
    if json { ("{\"found\":false}\n".to_string(), false) } else { (String::new(), false) }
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
    // Try `file:selector` / `file::selector` when the left side matches an indexed file;
    // if the left side looks like an explicit file path (`foo/bar.rs:sym` or `missing.rs:10`)
    // that is NOT in the workspace index, fail closed (`exit 1`) instead of slicing another file!
    let mut file_and_sel: Option<(u32, &str)> = None;
    if let Some((raw_file, selector)) = parse_slice_spec(spec) {
        let (norm_q, wd_cand) = normalize_user_rel_path(&ws.root, work_dir, raw_file);
        if let Some(ref wdc) = wd_cand
            && let Some(fid) = idx.find_exact_file_id(wdc)?
        {
            file_and_sel = Some((fid, selector));
        } else if let Some(fid) = idx.find_exact_file_id(&norm_q)? {
            file_and_sel = Some((fid, selector));
        } else if looks_like_file_path(raw_file) {
            let wd_pfx = wd_prefix_slash(&ws.root, work_dir);
            let all_files = idx.all_files()?;
            let mut fallback_fid: Option<u32> = None;
            for (fid, df) in all_files.iter().enumerate() {
                let rel = idx.str_span(df.path)?;
                if rel_has_path_suffix(rel, &norm_q) {
                    if wd_pfx.as_deref().is_some_and(|pfx| rel.starts_with(pfx)) {
                        file_and_sel = Some((fid as u32, selector));
                        break;
                    } else if fallback_fid.is_none() {
                        fallback_fid = Some(fid as u32);
                    }
                }
            }
            if file_and_sel.is_none() {
                file_and_sel = fallback_fid.map(|fid| (fid, selector));
            }
            if file_and_sel.is_none() {
                return Ok(slice_miss(json));
            }
        }
    }

    let mut explicit_line_req: Option<u32> = None;
    let (df, rel_path, syms, matched_sym_idx, start_ln, end_ln) =
        if let Some((fid, selector)) = file_and_sel {
            let df = idx.file(fid)?;
            let rel_path = idx.str_span(df.path)?;
            let syms = idx.file_syms(&df)?;
            let mut matched_sym_idx: Option<usize> = None;
            let (s_ln, e_ln) = if let Ok(line_no) = selector.parse::<u32>() {
                if line_no == 0 {
                    return Ok(slice_miss(json));
                }
                explicit_line_req = Some(line_no);
                let mut best: Option<(usize, u32)> = None;
                for (si, s) in syms.iter().enumerate() {
                    if line_no >= s.attr_start_line && line_no <= s.end_line {
                        let span = s.end_line.saturating_sub(s.attr_start_line);
                        if best.is_none_or(|(_, bspan)| span <= bspan) {
                            best = Some((si, span));
                        }
                    }
                }
                if let Some((si, _)) = best {
                    matched_sym_idx = Some(si);
                    (syms[si].attr_start_line, syms[si].end_line)
                } else {
                    (line_no.saturating_sub(5).max(1), line_no.saturating_add(20))
                }
            } else if let Some((a, b)) = selector.split_once('-')
                && let (Ok(la), Ok(lb)) = (a.parse::<u32>(), b.parse::<u32>())
            {
                if la == 0 || lb == 0 {
                    return Ok(slice_miss(json));
                }
                explicit_line_req = Some(la);
                (la, lb.max(la))
            } else {
                let (q_scope, q_name) = split_qualified_query(selector);
                let mut best_match: Option<(usize, i32)> = None;
                for (si, s) in syms.iter().enumerate() {
                    let sname = idx.str_span(s.name)?;
                    let sscope = idx.str_span(s.scope)?;
                    if sname == q_name && q_scope.is_none_or(|qs| sscope == qs) {
                        // Prefer real implementation body over 1-line TS overloads / C prototypes!
                        let mut score = s.rank_score as i32;
                        if (s.flags & crate::model::SYM_FLAG_PROTOTYPE) == 0 {
                            score += 10_000;
                        }
                        if (s.flags & SYM_FLAG_REEXPORT) == 0 {
                            score += 5_000;
                        }
                        if best_match.is_none_or(|(_, bs)| score > bs) {
                            best_match = Some((si, score));
                        }
                    }
                }
                let Some((si, _)) = best_match else {
                    return Ok(slice_miss(json));
                };
                matched_sym_idx = Some(si);
                (syms[si].attr_start_line, syms[si].end_line)
            };
            (df, rel_path, syms, matched_sym_idx, s_ln, e_ln)
        } else {
            let Some(dm) = find_ranked_defs(idx, spec)?.into_iter().next() else {
                return Ok(slice_miss(json));
            };
            let df = dm.file;
            let rel_path = idx.str_span(df.path)?;
            let syms = idx.file_syms(&df)?;
            let local_si = (dm.sym_id - df.sym_start) as usize;
            let matched = (local_si < syms.len()).then_some(local_si);
            (df, rel_path, syms, matched, dm.sym.attr_start_line, dm.sym.end_line)
        };

    // Read current file bytes safely via workspace `RootDirHandle` (`openat2` / `O_NOFOLLOW`)
    let mut src_buf = Vec::new();
    let rh = crate::sys::RootDirHandle::open(&ws.root);
    let read_ok = rh.read_rel_bounded_into(rel_path, MAX_SOURCE_FILE_BYTES, &mut src_buf).is_ok();
    if !read_ok || src_buf.is_empty() {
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
    let s_ln = start_ln.clamp(1, actual_lines);
    let e_ln = end_ln.clamp(s_ln, actual_lines);
    let byte_s = line_offs[(s_ln - 1) as usize] as usize;
    let byte_e = if (e_ln as usize) < line_offs.len() {
        line_offs[e_ln as usize] as usize
    } else {
        src_buf.len()
    };
    let raw_slice = String::from_utf8_lossy(&src_buf[byte_s..byte_e]);

    // Collect same-file helper signature stubs called by `matched_sym_idx`!
    let mut helper_stubs: Vec<(u32, SymKind, &str)> = Vec::new();
    if let Some(si) = matched_sym_idx {
        let global_sid = df.sym_start + (si as u32);
        let f_refs = idx.file_refs(&df)?;
        let mut called_names: HashSet<&str> = HashSet::new();
        for r in f_refs {
            if r.enclosing_sym == global_sid {
                called_names.insert(idx.str_span(r.name())?);
            }
        }
        for (oi, os) in syms.iter().enumerate() {
            if oi == si || (os.decl_line >= s_ln && os.end_line <= e_ln) {
                continue;
            }
            let oname = idx.str_span(os.name)?;
            if called_names.contains(oname) {
                helper_stubs.push((os.decl_line, os.sym_kind(), idx.str_span(os.sig)?));
            }
        }
    }

    if json {
        let mut out = String::with_capacity(raw_slice.len() + 256);
        let _ = write!(
            out,
            "{{\"path\":\"{}\",\"start_line\":{s_ln},\"end_line\":{e_ln},\"code\":\"{}\",\"helper_stubs\":[",
            json_escape(rel_path),
            json_escape(&raw_slice)
        );
        for (i, (ln, k, sig)) in helper_stubs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"line\":{ln},\"kind\":\"{}\",\"sig\":\"{}\"}}",
                k.label(),
                json_escape(sig)
            );
        }
        out.push_str("]}\n");
        return Ok((out, true));
    }

    let mut out = String::with_capacity(raw_slice.len() + 256);
    let _ = writeln!(out, "// {}:{}-{}", disp(rel_path, tty), s_ln, e_ln);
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
