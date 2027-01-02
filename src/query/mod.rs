//! Execution engine for the 5 native `zmap` subcommands:
//! `outline`, `def`, `refs`, `impact`, and `slice` (token-miserly text + `--json`).

mod refs_fallback;
pub mod slice_impact;

use std::{collections::HashSet, fmt::Write as _, path::Path};

use crate::{
    git::WorkspaceInfo,
    index::format::{
        DiskFile, DiskSym, FILE_FLAG_DIRTY, FILE_FLAG_TEST, IndexCorruptError, MappedIndex,
    },
    model::{
        Lang, ParsedUnit, REF_FLAG_STATIC_PATH, REF_FLAG_TEST, RefKind, SYM_FLAG_ENUM_VARIANT,
        SYM_FLAG_EXPORTED, SYM_FLAG_PROTOTYPE, SYM_FLAG_REEXPORT, SYM_FLAG_TEST, SymKind,
        is_test_path,
    },
    scan::{ScannerScratch, scan_source},
    simd::{active_tier, build_line_offsets},
    sys::{self, MAX_SOURCE_FILE_BYTES, json_escape_into, sanitize_tty_str},
};

pub use slice_impact::{
    ImpactOpts, parse_slice_spec, run_impact, run_impact_in_dir, run_slice, run_slice_in_dir,
};
#[allow(unused_imports)]
pub(crate) use slice_impact::{
    SliceLineSel, glob_match_path, glob_static_dir_prefix, has_glob_meta, looks_like_file_path,
    normalize_query_for_ws, normalize_user_rel_path, parse_line_selector,
    raw_is_redundant_repo_self, rel_has_path_suffix, resolve_query_file_ids, run_files,
    run_impact_in_dir_budget, run_slice_in_dir_budget, run_slice_in_dir_budget_with_miss,
    run_slice_in_dir_padded,
};
use slice_impact::{
    find_top_level_unindexed_decl, norm_ident_alnum_lower, resolve_existing_dir_rel_path,
    resolve_existing_rel_path, split_ident_words,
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

#[inline]
pub(super) fn strip_outer_call_or_generics(mut s: &str) -> &str {
    s = s.trim().trim_end_matches([',', ';']).trim_start_matches(['&', '*', '@']);
    if s.ends_with(')')
        && let Some(lp) = s.rfind('(')
        && lp > 0
        && !s[..lp].ends_with("operator")
    {
        s = &s[..lp];
    }
    if s.ends_with('>')
        && !s.starts_with("operator")
        && let Some(la) = s.find('<')
        && la > 0
    {
        s = s[..la].strip_suffix("::").unwrap_or(&s[..la]);
    }
    if s.len() > 1 && s.ends_with('!') {
        s = &s[..s.len() - 1];
    }
    s
}

#[inline]
pub(super) fn clean_sym_token(raw: &str) -> &str {
    strip_raw_ident(strip_outer_call_or_generics(raw))
}

#[inline]
fn normalize_scope_token(lhs: &str) -> Option<&str> {
    let seg = lhs.rsplit([':', '.', '/']).next().unwrap_or(lhs);
    let clean = clean_sym_token(seg);
    if clean.is_empty()
        || matches!(clean, "self" | "Self" | "this" | "$this" | "cls" | "super" | "crate")
    {
        None
    } else {
        Some(clean)
    }
}

#[inline]
pub(super) fn estimate_tokens(s: &str) -> usize {
    // Standard code BPE approximation (~3.6–4.0 bytes/token, conservative ceil at 3.5B/tok)
    (s.len() * 2).div_ceil(7).max(1)
}

#[inline]
pub(super) fn disp(raw: &str, tty: bool) -> std::borrow::Cow<'_, str> {
    sanitize_tty_str(raw, tty)
}

#[inline]
pub(super) fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    json_escape_into(s, out);
    out.push('"');
}

macro_rules! jput_one {
    ($out:expr, ($s:expr)) => {
        $crate::query::push_json_str($out, $s)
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
        $( $crate::query::jput_one!($out, $part); )+
    }};
}

#[allow(unused_imports)]
pub(super) use {jput, jput_one};

#[inline]
pub(super) fn is_ident_byte(b: u8) -> bool {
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
pub(super) fn strip_raw_ident(s: &str) -> &str {
    s.strip_prefix("r#").filter(|r| !r.is_empty()).unwrap_or(s)
}

#[inline]
pub(super) fn path_seg_match(rel_path: &str, q: &str) -> bool {
    let file_stem =
        rel_path.rsplit('/').next().unwrap_or(rel_path).split('.').next().unwrap_or(rel_path);
    file_stem.eq_ignore_ascii_case(q) || rel_path.split('/').any(|seg| seg.eq_ignore_ascii_case(q))
}

pub(super) fn path_matches_filter(rel_path: &str, pf_raw: &str) -> bool {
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

pub(super) fn split_scope_and_name(raw_q: &str) -> (Option<&str>, &str) {
    let q = strip_outer_call_or_generics(raw_q);
    if let Some((lhs, rhs)) = q.rsplit_once("::")
        && !lhs.is_empty()
        && !rhs.is_empty()
    {
        return (normalize_scope_token(lhs), clean_sym_token(rhs));
    }
    if !q.starts_with("operator")
        && let Some((lhs, rhs)) = q.rsplit_once("->")
        && !lhs.is_empty()
        && !rhs.is_empty()
    {
        return (normalize_scope_token(lhs), clean_sym_token(rhs));
    }
    if let Some((lhs, rhs)) = q.rsplit_once('.')
        && !lhs.is_empty()
        && !rhs.is_empty()
        && !rhs.contains('/')
    {
        return (normalize_scope_token(lhs), clean_sym_token(rhs));
    }
    if let Some((lhs, rhs)) = q.rsplit_once(':')
        && !lhs.is_empty()
        && !rhs.is_empty()
    {
        return (normalize_scope_token(lhs), clean_sym_token(rhs));
    }
    (None, clean_sym_token(q))
}

pub(super) fn parse_qualified_or_path_query(q: &str) -> (Option<&str>, Option<&str>, &str) {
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

pub(super) fn split_qualified_query(q: &str) -> (Option<&str>, &str) {
    let (_, sc, nm) = parse_qualified_or_path_query(q);
    (sc, nm)
}

pub(crate) fn parse_lang_mask_strict(raw: &str) -> Option<u64> {
    use crate::model::Lang;
    const fn bit(l: Lang) -> u64 {
        1u64 << ((l as u8) & 63)
    }
    let mut acc = 0u64;
    let mut saw_any = false;
    for part in raw.split([',', '|']).map(str::trim).filter(|s| !s.is_empty()) {
        saw_any = true;
        let low = part.to_ascii_lowercase();
        let m = match low.as_str() {
            "all" | "*" => u64::MAX,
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
                let probe = format!("x.{}", other.trim_start_matches('.'));
                Lang::from_path_bytes(probe.as_bytes()).map_or(0, bit)
            }
        };
        if m == 0 {
            return None;
        }
        acc |= m;
    }
    saw_any.then_some(acc)
}

#[allow(dead_code)]
pub(crate) fn parse_lang_mask(raw: &str) -> u64 {
    parse_lang_mask_strict(raw).unwrap_or(u64::MAX)
}

#[inline]
pub(super) fn file_matches_lang(df: &DiskFile, lang_mask: u64) -> bool {
    lang_mask == u64::MAX || (lang_mask & (1u64 << (df.lang & 63))) != 0
}

pub(crate) fn parse_kind_mask(raw: &str) -> Option<u32> {
    let mut acc = 0u32;
    let mut saw_any = false;
    for part in raw.split([',', '|']) {
        let p = part.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        saw_any = true;
        let bits = match p.as_str() {
            "fn" | "func" | "funcs" | "function" | "functions" => 1u32 << (SymKind::Function as u8),
            "method" | "methods" => 1u32 << (SymKind::Method as u8),
            "ctor" | "constructor" | "constructors" => 1u32 << (SymKind::Constructor as u8),
            "callable" | "callables" => {
                (1u32 << (SymKind::Function as u8))
                    | (1u32 << (SymKind::Method as u8))
                    | (1u32 << (SymKind::Constructor as u8))
                    | (1u32 << (SymKind::Macro as u8))
                    | (1u32 << (SymKind::Endpoint as u8))
            }
            "struct" | "structs" | "record" | "records" | "union" | "unions" => {
                (1u32 << (SymKind::Struct as u8)) | (1u32 << (SymKind::Union as u8))
            }
            "class" | "classes" | "contract" | "contracts" => {
                (1u32 << (SymKind::Class as u8)) | (1u32 << (SymKind::Contract as u8))
            }
            "enum" | "enums" => 1u32 << (SymKind::Enum as u8),
            "interface" | "interfaces" | "trait" | "traits" | "concept" | "concepts" => {
                (1u32 << (SymKind::Interface as u8)) | (1u32 << (SymKind::Trait as u8))
            }
            "type" | "types" | "alias" | "typedef" => {
                (1u32 << (SymKind::TypeAlias as u8))
                    | (1u32 << (SymKind::Struct as u8))
                    | (1u32 << (SymKind::Union as u8))
                    | (1u32 << (SymKind::Class as u8))
                    | (1u32 << (SymKind::Contract as u8))
                    | (1u32 << (SymKind::Enum as u8))
                    | (1u32 << (SymKind::Interface as u8))
                    | (1u32 << (SymKind::Trait as u8))
            }
            "typealias" | "type-alias" | "type_alias" => 1u32 << (SymKind::TypeAlias as u8),
            "const" | "consts" | "constant" | "constants" | "static" | "var" | "field"
            | "fields" => (1u32 << (SymKind::Constant as u8)) | (1u32 << (SymKind::Field as u8)),
            "mod" | "mods" | "module" | "modules" | "namespace" | "pkg" | "package" => {
                1u32 << (SymKind::Module as u8)
            }
            "event" | "events" | "error" | "errors" => {
                (1u32 << (SymKind::Event as u8)) | (1u32 << (SymKind::ErrorDef as u8))
            }
            "modifier" | "modifiers" | "macro" | "macros" => {
                (1u32 << (SymKind::Modifier as u8)) | (1u32 << (SymKind::Macro as u8))
            }
            "endpoint" | "endpoints" | "route" | "routes" => 1u32 << (SymKind::Endpoint as u8),
            "table" | "tables" | "view" | "views" => 1u32 << (SymKind::Table as u8),
            "all" | "*" => u32::MAX,
            _ => return None,
        };
        acc |= bits;
    }
    saw_any.then_some(acc)
}

#[inline]
fn sym_matches_kind(s: &DiskSym, kind_mask: u32) -> bool {
    kind_mask == u32::MAX || (kind_mask & (1u32 << (s.kind & 31))) != 0
}

pub(crate) struct OutlineExtra<'a> {
    pub extra_scopes: &'a [String],
    pub no_tests: bool,
    pub lang_mask: u64,
    pub kind_mask: u32,
    pub limit: Option<usize>,
    pub no_sigs: bool,
}

pub(super) fn index_has_scope_prefix(
    idx: &MappedIndex,
    scope_norm: &str,
) -> Result<bool, IndexCorruptError> {
    let clean = scope_norm.trim_matches('/');
    if clean.is_empty() {
        return Ok(idx.trailer.files.count > 0);
    }
    if idx.find_exact_file_id(clean)?.is_some() {
        return Ok(true);
    }
    let dir_pfx = format!("{clean}/");
    let total_files = idx.trailer.files.count as usize;
    let (mut lo, mut hi) = (0usize, total_files);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let df_mid = idx.file(mid as u32)?;
        if idx.str_span(df_mid.path)? < dir_pfx.as_str() {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo >= total_files {
        return Ok(false);
    }
    let rel = idx.str_span(idx.file(lo as u32)?.path)?;
    Ok(rel.starts_with(&dir_pfx))
}

#[derive(Clone, Debug)]
pub(crate) enum OutlineSymFilter {
    Lines(u32, u32),
    Symbol { scope_opt: Option<String>, name: String, ignore_case: bool },
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OutlinePlan {
    pub whole_workspace: bool,
    pub unfiltered_scopes: Vec<String>,
    pub filtered_files: Vec<(String, OutlineSymFilter)>,
    pub disk_files: Vec<(String, Lang)>,
}

#[inline]
fn str_eq_opt_case(a: &str, b: &str, ignore_case: bool) -> bool {
    if ignore_case { a.eq_ignore_ascii_case(b) } else { a == b }
}

#[inline]
fn bytes_eq_opt_case(a: &[u8], b: &[u8], ignore_case: bool) -> bool {
    if ignore_case { a.eq_ignore_ascii_case(b) } else { a == b }
}

#[inline]
fn scope_ends_with_seg(sc: &str, seg: &str, ignore_case: bool) -> bool {
    let (sb, qb) = (sc.as_bytes(), seg.as_bytes());
    sb.len() > qb.len()
        && bytes_eq_opt_case(&sb[sb.len() - qb.len()..], qb, ignore_case)
        && (sb[..sb.len() - qb.len()].ends_with(b"::") || sb[..sb.len() - qb.len()].ends_with(b"."))
}

#[inline]
fn scope_starts_with_seg(sc: &str, seg: &str, ignore_case: bool) -> bool {
    let (sb, qb) = (sc.as_bytes(), seg.as_bytes());
    sb.len() > qb.len()
        && bytes_eq_opt_case(&sb[..qb.len()], qb, ignore_case)
        && (sb[qb.len()..].starts_with(b"::") || sb[qb.len()..].starts_with(b"."))
}

fn outline_sym_matches_filter(
    raw_name: &str,
    raw_scope: &str,
    decl_line: u32,
    end_line: u32,
    flt: &OutlineSymFilter,
) -> bool {
    match flt {
        OutlineSymFilter::Lines(la, lb) => decl_line <= *lb && end_line >= *la,
        OutlineSymFilter::Symbol { scope_opt, name, ignore_case } => {
            let nm = strip_raw_ident(raw_name);
            let sc = strip_raw_ident(raw_scope);
            if let Some(qs) = scope_opt {
                if !str_eq_opt_case(nm, name, *ignore_case) {
                    return false;
                }
                str_eq_opt_case(sc, qs, *ignore_case) || scope_ends_with_seg(sc, qs, *ignore_case)
            } else {
                str_eq_opt_case(nm, name, *ignore_case)
                    || str_eq_opt_case(sc, name, *ignore_case)
                    || scope_ends_with_seg(sc, name, *ignore_case)
                    || scope_starts_with_seg(sc, name, *ignore_case)
            }
        }
    }
}

fn push_unique_str(vec: &mut Vec<String>, val: &str) {
    if !val.is_empty() && !vec.iter().any(|x| x == val) {
        vec.push(val.to_string());
    }
}

fn push_unique_disk_file(vec: &mut Vec<(String, Lang)>, rel: String, lang: Lang) {
    if !vec.iter().any(|(r, _)| r == &rel) {
        vec.push((rel, lang));
    }
}

pub(crate) fn resolve_outline_plan(
    ws_root: &Path,
    idx: &MappedIndex,
    work_dir: Option<&Path>,
    raw_scopes: &[String],
) -> Result<Result<OutlinePlan, String>, IndexCorruptError> {
    let rh = sys::RootDirHandle::open(ws_root);
    let mut plan = OutlinePlan::default();
    for raw in raw_scopes {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == "./"
            || raw_is_redundant_repo_self(ws_root, trimmed)
        {
            plan.whole_workspace = true;
            continue;
        }
        let (norm, wd_cand) = normalize_user_rel_path(ws_root, work_dir, trimmed);
        let canon_cand = work_dir
            .map(|wd| wd.join(trimmed))
            .unwrap_or_else(|| Path::new(trimmed).to_path_buf())
            .canonicalize()
            .ok()
            .and_then(|cp| {
                cp.strip_prefix(ws_root).ok().map(|r| r.to_string_lossy().replace('\\', "/"))
            });
        let mut matched = false;
        for cand_opt in [canon_cand.as_deref(), wd_cand.as_deref(), Some(norm.as_str())] {
            let Some(cand) = cand_opt else { continue };
            let c = cand.trim_matches('/');
            if c.is_empty() && (canon_cand.is_some() || Path::new(trimmed) == ws_root) {
                plan.whole_workspace = true;
                matched = true;
                break;
            }
            if !c.is_empty()
                && (index_has_scope_prefix(idx, c)?
                    || resolve_existing_dir_rel_path(ws_root, &rh, None, c).is_some()
                    || ws_root.join(c).is_dir())
            {
                push_unique_str(&mut plan.unfiltered_scopes, c);
                matched = true;
                break;
            }
        }
        if !matched && has_glob_meta(trimmed) {
            let mut glob_pats: Vec<String> = Vec::with_capacity(2);
            if let Some(ref wdc) = wd_cand {
                let wc = wdc.trim_matches('/');
                if !wc.is_empty() {
                    glob_pats.push(wc.to_string());
                }
            }
            let nc = norm.trim_matches('/');
            if !nc.is_empty() && !glob_pats.iter().any(|x| x == nc) {
                glob_pats.push(nc.to_string());
            }
            let mut any_hit = false;
            for df in idx.all_files()? {
                let rel = idx.str_span(df.path)?;
                if glob_pats.iter().any(|gp| glob_match_path(gp, rel, false)) {
                    push_unique_str(&mut plan.unfiltered_scopes, rel);
                    any_hit = true;
                }
            }
            if any_hit {
                matched = true;
            } else {
                let base_valid = glob_pats.iter().any(|gp| {
                    let pfx = glob_static_dir_prefix(gp);
                    pfx.is_empty()
                        || index_has_scope_prefix(idx, pfx).unwrap_or(false)
                        || resolve_existing_dir_rel_path(ws_root, &rh, None, pfx).is_some()
                        || ws_root.join(pfx).is_dir()
                });
                if base_valid {
                    matched = true;
                }
            }
        }
        if !matched {
            let fids = resolve_query_file_ids(ws_root, idx, work_dir, trimmed)?;
            if !fids.is_empty() {
                for fid in fids {
                    let p = idx.str_span(idx.file(fid)?.path)?;
                    push_unique_str(&mut plan.unfiltered_scopes, p);
                }
                matched = true;
            }
        }
        if !matched
            && let Some(existing_rel) = resolve_existing_rel_path(ws_root, &rh, work_dir, trimmed)
        {
            if idx.find_exact_file_id(&existing_rel)?.is_some() {
                push_unique_str(&mut plan.unfiltered_scopes, &existing_rel);
            } else if let Some(lang) = Lang::from_path_bytes(existing_rel.as_bytes()) {
                push_unique_disk_file(&mut plan.disk_files, existing_rel, lang);
            }
            matched = true;
        }
        if !matched && let Some((raw_file, selector)) = parse_slice_spec(trimmed) {
            let fids = resolve_query_file_ids(ws_root, idx, work_dir, raw_file)?;
            if !fids.is_empty() {
                match parse_line_selector(selector) {
                    Some(SliceLineSel::ZeroInvalid) => return Ok(Err(trimmed.to_string())),
                    Some(SliceLineSel::Single(ln)) => {
                        for fid in fids {
                            let p = idx.str_span(idx.file(fid)?.path)?;
                            plan.filtered_files
                                .push((p.to_string(), OutlineSymFilter::Lines(ln, ln)));
                        }
                        matched = true;
                    }
                    Some(SliceLineSel::Range(la, lb)) => {
                        for fid in fids {
                            let p = idx.str_span(idx.file(fid)?.path)?;
                            plan.filtered_files
                                .push((p.to_string(), OutlineSymFilter::Lines(la, lb)));
                        }
                        matched = true;
                    }
                    None => {
                        let (q_scope, q_name) = split_qualified_query(selector);
                        if !q_name.is_empty() {
                            for ic in [false, true] {
                                let flt = OutlineSymFilter::Symbol {
                                    scope_opt: q_scope.map(str::to_string),
                                    name: q_name.to_string(),
                                    ignore_case: ic,
                                };
                                let mut hit_fids = Vec::new();
                                for &fid in &fids {
                                    let df = idx.file(fid)?;
                                    let syms = idx.file_syms(&df)?;
                                    let mut file_hit = false;
                                    for s in syms {
                                        let (nm, sc) =
                                            (idx.str_span(s.name)?, idx.str_span(s.scope)?);
                                        if outline_sym_matches_filter(
                                            nm,
                                            sc,
                                            s.decl_line,
                                            s.end_line,
                                            &flt,
                                        ) {
                                            file_hit = true;
                                            break;
                                        }
                                    }
                                    if file_hit {
                                        hit_fids.push(fid);
                                    }
                                }
                                if !hit_fids.is_empty() {
                                    for fid in hit_fids {
                                        let p = idx.str_span(idx.file(fid)?.path)?;
                                        plan.filtered_files.push((p.to_string(), flt.clone()));
                                    }
                                    matched = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            } else if let Some(existing_rel) =
                resolve_existing_rel_path(ws_root, &rh, work_dir, raw_file)
            {
                if let Some(lang) = Lang::from_path_bytes(existing_rel.as_bytes()) {
                    match parse_line_selector(selector) {
                        Some(SliceLineSel::ZeroInvalid) => return Ok(Err(trimmed.to_string())),
                        Some(SliceLineSel::Single(ln)) => {
                            push_unique_disk_file(&mut plan.disk_files, existing_rel.clone(), lang);
                            plan.filtered_files
                                .push((existing_rel, OutlineSymFilter::Lines(ln, ln)));
                            matched = true;
                        }
                        Some(SliceLineSel::Range(la, lb)) => {
                            push_unique_disk_file(&mut plan.disk_files, existing_rel.clone(), lang);
                            plan.filtered_files
                                .push((existing_rel, OutlineSymFilter::Lines(la, lb)));
                            matched = true;
                        }
                        None => {
                            let (q_scope, q_name) = split_qualified_query(selector);
                            if !q_name.is_empty() {
                                push_unique_disk_file(
                                    &mut plan.disk_files,
                                    existing_rel.clone(),
                                    lang,
                                );
                                plan.filtered_files.push((
                                    existing_rel,
                                    OutlineSymFilter::Symbol {
                                        scope_opt: q_scope.map(str::to_string),
                                        name: q_name.to_string(),
                                        ignore_case: false,
                                    },
                                ));
                                matched = true;
                            }
                        }
                    }
                } else {
                    matched = true;
                }
            }
        }
        if !matched
            && !trimmed.ends_with('/')
            && !trimmed.contains('\\')
            && !looks_like_file_path(trimmed)
        {
            let defs = find_ranked_defs_ext(idx, trimmed, false)?;
            if !defs.is_empty() {
                let (q_scope, q_name) = split_qualified_query(trimmed);
                let sym_name = if q_name.is_empty() { trimmed } else { q_name };
                let flt = OutlineSymFilter::Symbol {
                    scope_opt: q_scope.map(str::to_string),
                    name: sym_name.to_string(),
                    ignore_case: false,
                };
                for d in defs {
                    let p = idx.str_span(d.file.path)?;
                    if !plan.filtered_files.iter().any(|(fp, _)| fp == p) {
                        plan.filtered_files.push((p.to_string(), flt.clone()));
                    }
                }
                matched = true;
            }
        }
        if !matched {
            return Ok(Err(trimmed.to_string()));
        }
    }
    Ok(Ok(plan))
}

#[allow(dead_code)]
pub(crate) fn resolve_outline_scopes(
    ws_root: &Path,
    idx: &MappedIndex,
    work_dir: Option<&Path>,
    raw_scopes: &[String],
) -> Result<Result<Vec<String>, String>, IndexCorruptError> {
    match resolve_outline_plan(ws_root, idx, work_dir, raw_scopes)? {
        Ok(plan) if plan.whole_workspace => Ok(Ok(Vec::new())),
        Ok(plan) => {
            let mut out = plan.unfiltered_scopes;
            for (fp, _) in plan.filtered_files {
                push_unique_str(&mut out, &fp);
            }
            for (fp, _) in plan.disk_files {
                push_unique_str(&mut out, &fp);
            }
            Ok(Ok(out))
        }
        Err(missing) => Ok(Err(missing)),
    }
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
    let extra = OutlineExtra {
        extra_scopes: &[],
        no_tests,
        lang_mask,
        kind_mask: u32::MAX,
        limit,
        no_sigs: false,
    };
    run_outline_with_extra(ws, idx, opts, &extra, tty)
}

pub(crate) fn run_outline_with_extra(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &OutlineOpts,
    extra: &OutlineExtra<'_>,
    tty: bool,
) -> Result<(String, usize), IndexCorruptError> {
    let mut plan = OutlinePlan::default();
    let s0 = opts.scope_rel.trim_matches('/');
    if !s0.is_empty() {
        plan.unfiltered_scopes.push(s0.to_string());
    }
    for es in extra.extra_scopes {
        let trim_es = es.trim_matches('/');
        if !trim_es.is_empty() {
            push_unique_str(&mut plan.unfiltered_scopes, trim_es);
        }
    }
    if plan.unfiltered_scopes.is_empty() {
        plan.whole_workspace = true;
    }
    run_outline_with_plan(ws, idx, opts, extra, &plan, tty)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn run_outline_with_plan(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &OutlineOpts,
    extra: &OutlineExtra<'_>,
    plan: &OutlinePlan,
    tty: bool,
) -> Result<(String, usize), IndexCorruptError> {
    let no_tests = extra.no_tests;
    let lang_mask = extra.lang_mask;
    let kind_mask = extra.kind_mask;
    let limit = extra.limit;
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

    let mut scopes_buf: Vec<&str> =
        Vec::with_capacity(plan.unfiltered_scopes.len() + plan.filtered_files.len());
    for us in &plan.unfiltered_scopes {
        let t = us.trim_matches('/');
        if !t.is_empty() && !scopes_buf.contains(&t) {
            scopes_buf.push(t);
        }
    }
    for (fp, _) in &plan.filtered_files {
        let t = fp.trim_matches('/');
        if !t.is_empty() && !scopes_buf.contains(&t) {
            scopes_buf.push(t);
        }
    }
    scopes_buf.sort_unstable();

    struct CandSym<'a> {
        fid: u32,
        rel_path: &'a str,
        sym: DiskSym,
        priority: u64,
        est_toks: usize,
    }

    let defer_path_str = plan.whole_workspace
        && plan.filtered_files.is_empty()
        && opts.max_depth.is_none()
        && git_idx.is_none();
    let mut scoped_bytes = 0usize;
    let mut eligible_files: Vec<(u32, DiskFile, &str, u64)> =
        Vec::with_capacity(total_files.min(4096));
    let mut seen_fid: Option<HashSet<u32>> = (scopes_buf.len() > 1
        || plan.whole_workspace && !scopes_buf.is_empty())
    .then(|| HashSet::with_capacity(64));
    let mut push_if_eligible = |fid: u32,
                                df: DiskFile,
                                cur_scope: &str|
     -> Result<bool, IndexCorruptError> {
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
        if !cur_scope.is_empty() && !rel.starts_with(cur_scope) {
            return Ok(false);
        }
        if !cur_scope.is_empty()
            && rel != cur_scope
            && !rel.strip_prefix(cur_scope).is_some_and(|r| r.starts_with('/'))
        {
            return Ok(true);
        }
        if let Some(sf) = &mut seen_fid
            && !sf.insert(fid)
        {
            return Ok(true);
        }
        if !file_matches_lang(&df, lang_mask) || (no_tests && (df.flags & FILE_FLAG_TEST) != 0) {
            return Ok(true);
        }
        if let Some(md) = opts.max_depth {
            let sub = if cur_scope.is_empty() {
                rel
            } else {
                rel.strip_prefix(cur_scope).unwrap_or(rel).trim_start_matches('/')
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

    if plan.whole_workspace {
        for (fid, &df) in idx.all_files()?.iter().enumerate() {
            let _ = push_if_eligible(fid as u32, df, "")?;
        }
    } else if !scopes_buf.is_empty() {
        for sc in &scopes_buf {
            let (mut lo, mut hi) = (0usize, total_files);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let df_mid = idx.file(mid as u32)?;
                if idx.str_span(df_mid.path)? < *sc {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            for fid in lo..total_files {
                if !push_if_eligible(fid as u32, idx.file(fid as u32)?, sc)? {
                    break;
                }
            }
        }
        if scopes_buf.len() > 1 {
            eligible_files.sort_unstable_by_key(|e| e.0);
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
        let is_unfiltered = plan.whole_workspace
            || plan.unfiltered_scopes.iter().any(|u| {
                let ut = u.trim_matches('/');
                rel == ut || rel.strip_prefix(ut).is_some_and(|r| r.starts_with('/'))
            });
        let has_sym_filter = !is_unfiltered
            && plan
                .filtered_files
                .iter()
                .any(|(fp, flt)| fp == rel && matches!(flt, OutlineSymFilter::Symbol { .. }));
        for &s in idx.file_syms(df)? {
            if (opts.exported_only && (s.flags & SYM_FLAG_EXPORTED) == 0)
                || (no_tests && (s.flags & SYM_FLAG_TEST) != 0)
                || ((s.flags & SYM_FLAG_ENUM_VARIANT) != 0
                    && kind_mask == u32::MAX
                    && !has_sym_filter)
                || !sym_matches_kind(&s, kind_mask)
            {
                continue;
            }
            if !is_unfiltered {
                let (nm, sc) = (idx.str_span(s.name)?, idx.str_span(s.scope)?);
                let ok = plan.filtered_files.iter().any(|(fp, flt)| {
                    fp == rel && outline_sym_matches_filter(nm, sc, s.decl_line, s.end_line, flt)
                });
                if !ok {
                    continue;
                }
            }
            // Read inline `Span32.len` directly from `DiskSym` without faulting `arena` pages
            // for thousands of symbols that `--budget` will discard!
            let (sig_len, doc_len) = (s.sig.len as usize, s.doc.len as usize);
            let line_bytes = if opts.json {
                sig_len + doc_len + (s.name.len as usize) + 72
            } else if extra.no_sigs {
                (s.name.len as usize) + 20
            } else {
                sig_len + doc_len.min(60) + 18
            };
            let est_toks = (line_bytes * 2).div_ceil(7).max(4);
            let exp_mult: u64 = if (s.flags & SYM_FLAG_EXPORTED) != 0 { 150 } else { 85 };
            let prio = (file_upper * (s.rank_score as u64).max(10) * exp_mult) / 10_000;
            cands.push(CandSym { fid, rel_path: rel, sym: s, priority: prio, est_toks });
        }
    }

    struct AdhocSym {
        name: String,
        scope: String,
        sig: String,
        doc: String,
        route: String,
        kind: SymKind,
        decl_line: u32,
        end_line: u32,
        exported: bool,
    }
    struct AdhocFile {
        rel_path: String,
        lang: Lang,
        syms: Vec<AdhocSym>,
    }
    let mut adhoc_files: Vec<AdhocFile> = Vec::new();
    if !plan.disk_files.is_empty() {
        let rh = sys::RootDirHandle::open(&ws.root);
        let mut src_buf = Vec::new();
        let mut scratch = ScannerScratch::new();
        let mut unit = ParsedUnit::default();
        for (rel, lang) in &plan.disk_files {
            if (lang_mask & (1u64 << (*lang as u8))) == 0
                || (no_tests && is_test_path(rel))
                || rh.read_rel_bounded_into(rel, MAX_SOURCE_FILE_BYTES, &mut src_buf).is_err()
                || src_buf.is_empty()
            {
                continue;
            }
            scoped_bytes = scoped_bytes.saturating_add(src_buf.len());
            if !scan_source(&src_buf, *lang, rel, &mut scratch, &mut unit) {
                continue;
            }
            let is_unfiltered =
                plan.whole_workspace || !plan.filtered_files.iter().any(|(fp, _)| fp == rel);
            let has_sym_filter = !is_unfiltered
                && plan
                    .filtered_files
                    .iter()
                    .any(|(fp, flt)| fp == rel && matches!(flt, OutlineSymFilter::Symbol { .. }));
            let mut fsyms = Vec::new();
            for es in &unit.syms {
                if (opts.exported_only && (es.flags & SYM_FLAG_EXPORTED) == 0)
                    || (no_tests && (es.flags & SYM_FLAG_TEST) != 0)
                    || ((es.flags & SYM_FLAG_ENUM_VARIANT) != 0
                        && kind_mask == u32::MAX
                        && !has_sym_filter)
                    || (kind_mask != u32::MAX && (kind_mask & (1u32 << (es.kind as u8 & 31))) == 0)
                {
                    continue;
                }
                let nm = unit.str_at(es.name);
                let sc = unit.str_at(es.scope);
                if !is_unfiltered {
                    let ok = plan.filtered_files.iter().any(|(fp, flt)| {
                        fp == rel
                            && outline_sym_matches_filter(nm, sc, es.decl_line, es.end_line, flt)
                    });
                    if !ok {
                        continue;
                    }
                }
                fsyms.push(AdhocSym {
                    name: nm.to_string(),
                    scope: sc.to_string(),
                    sig: unit.str_at(es.sig).to_string(),
                    doc: unit.str_at(es.doc).to_string(),
                    route: unit.str_at(es.route).to_string(),
                    kind: es.kind,
                    decl_line: es.decl_line,
                    end_line: es.end_line,
                    exported: (es.flags & SYM_FLAG_EXPORTED) != 0,
                });
            }
            if !fsyms.is_empty() {
                adhoc_files.push(AdhocFile { rel_path: rel.clone(), lang: *lang, syms: fsyms });
            }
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
    if let Some(max_n) = limit {
        let mut rem = max_n.saturating_sub(cands.len());
        for af in &mut adhoc_files {
            if af.syms.len() > rem {
                af.syms.truncate(rem);
            }
            rem = rem.saturating_sub(af.syms.len());
        }
        adhoc_files.retain(|af| !af.syms.is_empty());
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
        for af in &adhoc_files {
            if !first_file {
                out.push_str("]},");
            }
            first_file = false;
            jput!(
                &mut out,
                "{\"path\":",
                (af.rel_path.as_str()),
                [",\"lang\":\"{}\",\"pagerank\":100,\"symbols\":[", af.lang.label()]
            );
            for (si, s) in af.syms.iter().enumerate() {
                if si > 0 {
                    out.push(',');
                }
                jput!(
                    &mut out,
                    "{\"name\":",
                    (s.name.as_str()),
                    [
                        ",\"kind\":\"{}\",\"line\":{},\"end_line\":{},\"exported\":{}",
                        s.kind.label(),
                        s.decl_line,
                        s.end_line,
                        s.exported
                    ]
                );
                if !s.scope.is_empty() {
                    jput!(&mut out, ",\"scope\":", (s.scope.as_str()));
                }
                if !s.route.is_empty() {
                    jput!(&mut out, ",\"route\":", (s.route.as_str()));
                }
                jput!(&mut out, ",\"sig\":", (s.sig.as_str()));
                if !s.doc.is_empty() {
                    jput!(&mut out, ",\"doc\":", (s.doc.as_str()));
                }
                out.push('}');
            }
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
        if extra.no_sigs {
            let name = idx.str_span(s.name)?;
            let _ = write!(out, "{} ", s.sym_kind().label());
            if !scope.is_empty() {
                let _ = write!(out, "{}.", disp(scope, tty));
            }
            let _ = write!(out, "{}", disp(name, tty));
        } else {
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
        }
        out.push('\n');
    }
    for af in &adhoc_files {
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(out, "{}:", disp(&af.rel_path, tty));
        for s in &af.syms {
            let indent = if s.scope.is_empty() { "  " } else { "    " };
            let _ = write!(out, "{indent}{:>4}: ", s.decl_line);
            if !s.route.is_empty() {
                let _ = write!(out, "[{}] ", disp(&s.route, tty));
            }
            if extra.no_sigs {
                let _ = write!(out, "{} ", s.kind.label());
                if !s.scope.is_empty() {
                    let _ = write!(out, "{}.", disp(&s.scope, tty));
                }
                let _ = write!(out, "{}", disp(&s.name, tty));
            } else {
                if !s.scope.is_empty() && !sig_has_scope_prefix(&s.sig, &s.scope) {
                    let _ = write!(out, "{}.", disp(&s.scope, tty));
                }
                let _ = write!(out, "{}", disp(&s.sig, tty));
                if !s.doc.is_empty() && opts.token_budget.is_none_or(|b| b >= 800) {
                    let short_doc = if s.doc.len() > 72 {
                        let mut cut = 72;
                        while !s.doc.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        &s.doc[..cut]
                    } else {
                        s.doc.as_str()
                    };
                    let _ = write!(out, "  // {}", disp(short_doc, tty));
                }
            }
            out.push('\n');
        }
    }
    Ok((out, scoped_bytes))
}

// ==================== 2. DEF ====================

#[derive(Clone, Copy)]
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
    find_ranked_defs_ext(idx, query, false)
}

pub(crate) fn find_ranked_defs_ext(
    idx: &MappedIndex,
    query: &str,
    ignore_case: bool,
) -> Result<Vec<DefMatch>, IndexCorruptError> {
    find_ranked_defs_filtered(idx, query, ignore_case, false, false, u64::MAX, u32::MAX)
}

pub(crate) fn find_ranked_defs_filtered(
    idx: &MappedIndex,
    query: &str,
    ignore_case: bool,
    no_tests: bool,
    exported_only: bool,
    lang_mask: u64,
    kind_mask: u32,
) -> Result<Vec<DefMatch>, IndexCorruptError> {
    let (path_opt, qual_opt, base_name) = parse_qualified_or_path_query(query);
    let score_ids = |ids: &[u32]| -> Result<Vec<DefMatch>, IndexCorruptError> {
        let mut out = Vec::with_capacity(ids.len());
        for &sid in ids {
            let sym = idx.sym(sid)?;
            let file = idx.file(sym.file_id)?;
            if !file_matches_lang(&file, lang_mask)
                || !sym_matches_kind(&sym, kind_mask)
                || (exported_only && (sym.flags & SYM_FLAG_EXPORTED) == 0)
                || (no_tests
                    && ((sym.flags & SYM_FLAG_TEST) != 0 || (file.flags & FILE_FLAG_TEST) != 0))
            {
                continue;
            }
            let scope = strip_raw_ident(idx.str_span(sym.scope)?);
            let path = idx.str_span(file.path)?;
            if let Some(pf) = path_opt
                && !path_matches_filter(path, pf)
            {
                continue;
            }
            let mut score = sym.rank_score as i32;
            if strip_raw_ident(idx.str_span(sym.name)?) == base_name {
                score += 60;
            }
            if path_opt.is_some() {
                score += 1000;
            }
            if let Some(q) = qual_opt {
                if scope == q {
                    score += 1000;
                } else if scope.eq_ignore_ascii_case(q)
                    || (scope.is_empty() && path_seg_match(path, q))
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
            out.push(DefMatch { sym_id: sid, sym, file, score });
        }
        Ok(out)
    };

    let mut ids = Vec::with_capacity(8);
    let mut matches = Vec::new();
    if !ignore_case {
        idx.lookup_syms_by_name(base_name, &mut ids)?;
        matches = score_ids(&ids)?;
    }
    if (ignore_case || matches.is_empty()) && !base_name.is_empty() {
        let total_syms = idx.sym_count();
        ids.clear();
        for sid in 0..total_syms {
            let s = idx.sym(sid)?;
            let s_name = strip_raw_ident(idx.str_span(s.name)?);
            if s_name.eq_ignore_ascii_case(base_name) {
                ids.push(sid);
            }
        }
        matches = score_ids(&ids)?;
        if matches.is_empty() {
            let norm_q = norm_ident_alnum_lower(base_name);
            if norm_q.len() >= 3 {
                ids.clear();
                for sid in 0..total_syms {
                    let s = idx.sym(sid)?;
                    let s_name = strip_raw_ident(idx.str_span(s.name)?);
                    if norm_ident_alnum_lower(s_name) == norm_q {
                        ids.push(sid);
                    }
                }
                matches = score_ids(&ids)?;
            }
            if matches.is_empty() && qual_opt.is_none() && norm_q.len() >= 6 {
                let q_words = split_ident_words(base_name);
                if q_words.len() >= 2 {
                    ids.clear();
                    for sid in 0..total_syms {
                        let s = idx.sym(sid)?;
                        let s_name = strip_raw_ident(idx.str_span(s.name)?);
                        let s_words = split_ident_words(s_name);
                        if s_words.len() < q_words.len() {
                            continue;
                        }
                        let mut si = 0usize;
                        let mut all_ok = true;
                        for qw in &q_words {
                            while si < s_words.len() && s_words[si] != *qw {
                                si += 1;
                            }
                            if si == s_words.len() {
                                all_ok = false;
                                break;
                            }
                            si += 1;
                        }
                        if all_ok {
                            ids.push(sid);
                        }
                    }
                    matches = score_ids(&ids)?;
                }
            }
        }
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
    run_def_filtered(idx, symbol, false, false, u64::MAX, u32::MAX, false, None, json, tty)
}

#[allow(dead_code)]
pub(crate) fn run_def_ext(
    idx: &MappedIndex,
    symbol: &str,
    no_tests: bool,
    lang_mask: u64,
    limit: Option<usize>,
    json: bool,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_def_filtered(idx, symbol, no_tests, false, lang_mask, u32::MAX, false, limit, json, tty)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_def_filtered(
    idx: &MappedIndex,
    symbol: &str,
    no_tests: bool,
    exported_only: bool,
    lang_mask: u64,
    kind_mask: u32,
    ignore_case: bool,
    limit: Option<usize>,
    json: bool,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_def_filtered_budget(
        idx,
        symbol,
        no_tests,
        exported_only,
        lang_mask,
        kind_mask,
        ignore_case,
        limit,
        None,
        json,
        tty,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_def_filtered_budget(
    idx: &MappedIndex,
    symbol: &str,
    no_tests: bool,
    exported_only: bool,
    lang_mask: u64,
    kind_mask: u32,
    ignore_case: bool,
    limit: Option<usize>,
    token_budget: Option<usize>,
    json: bool,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    let mut defs = find_ranked_defs_filtered(
        idx,
        symbol,
        ignore_case,
        no_tests,
        exported_only,
        lang_mask,
        kind_mask,
    )?;
    if let Some(lim) = limit {
        defs.truncate(lim);
    }
    let mut omitted_budget = 0usize;
    if let Some(b) = token_budget {
        let total_before = defs.len();
        let mut used = if json { 4usize } else { 0usize };
        let mut keep = 0usize;
        for d in &defs {
            let row_toks =
                ((d.file.path.len as usize + d.sym.sig.len as usize + d.sym.doc.len as usize + 28)
                    * 2)
                .div_ceil(7)
                .max(6);
            if keep > 0 && used + row_toks > b {
                break;
            }
            if b == 0 {
                break;
            }
            used += row_toks;
            keep += 1;
        }
        defs.truncate(keep);
        omitted_budget = total_before.saturating_sub(keep);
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
    if omitted_budget > 0 {
        let _ = writeln!(out, "// ... {omitted_budget} more definitions omitted (--budget)");
    }
    Ok((out, true))
}

pub(super) fn find_member_line_in_type_span(
    src_buf: &[u8],
    line_offs: &[u32],
    decl_line: u32,
    end_line: u32,
    actual_lines: u32,
    member: &str,
) -> Option<(u32, String)> {
    let mb = member.as_bytes();
    if mb.is_empty() {
        return None;
    }
    let lo = decl_line.max(1).min(actual_lines);
    let hi = end_line.max(lo).min(actual_lines);
    for ln in lo..=hi {
        let bs = line_offs[(ln - 1) as usize] as usize;
        let be = line_offs.get(ln as usize).map_or(src_buf.len(), |&o| o as usize);
        let raw_ln = std::str::from_utf8(&src_buf[bs..be]).ok()?.trim();
        if raw_ln.is_empty()
            || raw_ln.starts_with("//")
            || raw_ln.starts_with("/*")
            || raw_ln.starts_with('*')
            || raw_ln.starts_with('#')
        {
            continue;
        }
        let code_part = raw_ln.split("//").next().unwrap_or(raw_ln);
        let search_slice = if ln == lo {
            code_part
                .find(['{', ':'])
                .and_then(|p| (ln < hi || p + 1 < code_part.len()).then_some(&code_part[p + 1..]))
                .unwrap_or(if ln < hi { "" } else { code_part })
        } else {
            code_part
        };
        let sb = search_slice.as_bytes();
        let mut pos = 0usize;
        while pos + mb.len() <= sb.len() {
            if &sb[pos..pos + mb.len()] == mb {
                let left_ok = pos == 0 || !is_ident_byte(sb[pos - 1]);
                let right_ok = pos + mb.len() == sb.len() || !is_ident_byte(sb[pos + mb.len()]);
                if left_ok && right_ok {
                    let clean_sig = code_part.trim().trim_end_matches(',').trim();
                    return Some((ln, clean_sig.to_string()));
                }
            }
            pos += 1;
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_find_enclosing_field_def(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    symbol: &str,
    no_tests: bool,
    lang_mask: u64,
    ignore_case: bool,
    json: bool,
    tty: bool,
) -> Result<Option<(String, bool)>, IndexCorruptError> {
    let (path_opt, ty_opt, member) = parse_qualified_or_path_query(symbol);
    if member.is_empty() {
        return Ok(None);
    }
    let rh = sys::RootDirHandle::open(&ws.root);
    let mut src_buf = Vec::new();
    let mut line_offs = Vec::new();

    if let Some(ty_name) = ty_opt {
        let ty_query =
            if let Some(pf) = path_opt { format!("{pf}:{ty_name}") } else { ty_name.to_string() };
        let ty_defs = find_ranked_defs_ext(idx, &ty_query, ignore_case)?;
        for d in ty_defs {
            if !file_matches_lang(&d.file, lang_mask)
                || (no_tests
                    && ((d.sym.flags & SYM_FLAG_TEST) != 0 || (d.file.flags & FILE_FLAG_TEST) != 0))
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
            if let Some((fld_ln, fld_sig)) = find_member_line_in_type_span(
                &src_buf,
                &line_offs,
                d.sym.decl_line,
                d.sym.end_line,
                actual_lines,
                member,
            ) {
                let ty_canon = idx.str_span(d.sym.name)?;
                let kind_lbl = if d.sym.sym_kind() == SymKind::Enum { "variant" } else { "field" };
                if json {
                    let mut out = String::with_capacity(192);
                    jput!(
                        &mut out,
                        "{\"definitions\":[{\"path\":",
                        (rel),
                        [
                            ",\"line\":{fld_ln},\"end_line\":{fld_ln},\"kind\":\"{kind_lbl}\",\"name\":"
                        ],
                        (member),
                        [
                            ",\"exported\":{},\"test\":{},\"reexport\":false,\"prototype\":false,\"scope\":",
                            (d.sym.flags & SYM_FLAG_EXPORTED) != 0,
                            (d.sym.flags & SYM_FLAG_TEST) != 0
                        ],
                        (ty_canon),
                        ",\"sig\":",
                        (&fld_sig),
                        "}]}\n"
                    );
                    return Ok(Some((out, true)));
                }
                let out = format!(
                    "{}:{fld_ln}-{fld_ln}\t[{kind_lbl}]\t{}.{}\n",
                    disp(rel, tty),
                    disp(ty_canon, tty),
                    disp(&fld_sig, tty)
                );
                return Ok(Some((out, true)));
            }
        }
        return Ok(None);
    }

    // Unqualified (`def-bare`) fallback: resolve bare enum variants, struct/class fields,
    // and top-level unindexed module variables/dicts/prompts (`phase_prompts = { ... }`).
    if member.len() < 2 {
        return Ok(None);
    }
    let all_files = idx.all_files()?;
    let mut ref_fids = HashSet::new();
    let mut ref_ids = Vec::new();
    idx.lookup_refs_by_name(member, &mut ref_ids)?;
    for rid in ref_ids {
        let r = idx.rref(rid)?;
        ref_fids.insert(r.file_id);
    }
    let mut cand_fids = Vec::with_capacity(all_files.len().min(96));
    for pass in [true, false] {
        for (fid_usize, df) in all_files.iter().enumerate() {
            let fid = fid_usize as u32;
            if (ref_fids.contains(&fid)) != pass {
                continue;
            }
            if !file_matches_lang(df, lang_mask) || (no_tests && (df.flags & FILE_FLAG_TEST) != 0) {
                continue;
            }
            let rel = idx.str_span(df.path)?;
            if let Some(pf) = path_opt
                && !path_matches_filter(rel, pf)
            {
                continue;
            }
            cand_fids.push(fid);
            if cand_fids.len() >= 96 {
                break;
            }
        }
        if cand_fids.len() >= 96 {
            break;
        }
    }

    let mut top_var_fallback: Option<(String, bool, u32, u32, String)> = None;
    for fid in cand_fids {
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
        for s in idx.file_syms(&df)? {
            if no_tests && (s.flags & SYM_FLAG_TEST) != 0 {
                continue;
            }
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
            if let Some((fld_ln, fld_sig)) = find_member_line_in_type_span(
                &src_buf,
                &line_offs,
                s.decl_line,
                s.end_line,
                actual_lines,
                member,
            ) {
                let ty_canon = idx.str_span(s.name)?;
                let kind_lbl = if s.sym_kind() == SymKind::Enum { "variant" } else { "field" };
                if json {
                    let mut out = String::with_capacity(192);
                    jput!(
                        &mut out,
                        "{\"definitions\":[{\"path\":",
                        (rel),
                        [
                            ",\"line\":{fld_ln},\"end_line\":{fld_ln},\"kind\":\"{kind_lbl}\",\"name\":"
                        ],
                        (member),
                        [
                            ",\"exported\":{},\"test\":{},\"reexport\":false,\"prototype\":false,\"scope\":",
                            (s.flags & SYM_FLAG_EXPORTED) != 0,
                            (s.flags & SYM_FLAG_TEST) != 0
                        ],
                        (ty_canon),
                        ",\"sig\":",
                        (&fld_sig),
                        "}]}\n"
                    );
                    return Ok(Some((out, true)));
                }
                let out = format!(
                    "{}:{fld_ln}-{fld_ln}\t[{kind_lbl}]\t{}.{}\n",
                    disp(rel, tty),
                    disp(ty_canon, tty),
                    disp(&fld_sig, tty)
                );
                return Ok(Some((out, true)));
            }
        }
        if top_var_fallback.is_none()
            && let Some((decl_ln, end_ln, sig_s)) =
                find_top_level_unindexed_decl(&src_buf, &line_offs, actual_lines, member)
        {
            top_var_fallback =
                Some((rel.to_string(), (df.flags & FILE_FLAG_TEST) != 0, decl_ln, end_ln, sig_s));
        }
    }

    if let Some((rel, is_test, decl_ln, end_ln, sig_s)) = top_var_fallback {
        if json {
            let mut out = String::with_capacity(192);
            jput!(
                &mut out,
                "{\"definitions\":[{\"path\":",
                (&rel),
                [",\"line\":{decl_ln},\"end_line\":{end_ln},\"kind\":\"var\",\"name\":"],
                (member),
                [
                    ",\"exported\":true,\"test\":{is_test},\"reexport\":false,\"prototype\":false,\"sig\":"
                ],
                (&sig_s),
                "}]}\n"
            );
            return Ok(Some((out, true)));
        }
        let out = format!("{}:{decl_ln}-{end_ln}\t[var]\t{}\n", disp(&rel, tty), disp(&sig_s, tty));
        return Ok(Some((out, true)));
    }

    Ok(None)
}

// ==================== 3. REFS ====================

/// Returns `true` ONLY when a call site's qualifier `r_qual` provably belongs to a competing
/// static/class scope rather than a local instance receiver (`svc.settle_invoice(...)`!).
#[inline]
pub(super) fn is_conflicting_call_qualifier(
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
    run_refs_filtered(idx, opts, u64::MAX, false, None, tty)
}

#[allow(dead_code)]
pub(crate) fn run_refs_ext(
    idx: &MappedIndex,
    opts: &RefsOpts,
    lang_mask: u64,
    limit: Option<usize>,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_refs_filtered(idx, opts, lang_mask, false, limit, tty)
}

pub(crate) fn run_refs_filtered(
    idx: &MappedIndex,
    opts: &RefsOpts,
    lang_mask: u64,
    ignore_case: bool,
    limit: Option<usize>,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_refs_with_site_filter(idx, opts, None, lang_mask, ignore_case, limit, tty)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_refs_with_site_filter(
    idx: &MappedIndex,
    opts: &RefsOpts,
    site_filter: Option<&str>,
    lang_mask: u64,
    ignore_case: bool,
    limit: Option<usize>,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_refs_with_site_filter_budget(
        idx,
        opts,
        site_filter,
        lang_mask,
        ignore_case,
        limit,
        None,
        tty,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_refs_with_site_filter_budget(
    idx: &MappedIndex,
    opts: &RefsOpts,
    site_filter: Option<&str>,
    lang_mask: u64,
    ignore_case: bool,
    limit: Option<usize>,
    token_budget: Option<usize>,
    tty: bool,
) -> Result<(String, bool), IndexCorruptError> {
    run_refs_with_site_filter_budget_ext(
        idx,
        opts,
        site_filter,
        lang_mask,
        ignore_case,
        limit,
        token_budget,
        tty,
    )
    .map(|(s, ok, _)| (s, ok))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_refs_with_site_filter_budget_ext(
    idx: &MappedIndex,
    opts: &RefsOpts,
    site_filter: Option<&str>,
    lang_mask: u64,
    ignore_case: bool,
    limit: Option<usize>,
    token_budget: Option<usize>,
    tty: bool,
) -> Result<(String, bool, bool), IndexCorruptError> {
    run_refs_with_site_filter_budget_ws(
        None,
        idx,
        opts,
        site_filter,
        lang_mask,
        ignore_case,
        limit,
        token_budget,
        tty,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_refs_with_site_filter_budget_ws(
    ws: Option<&WorkspaceInfo>,
    idx: &MappedIndex,
    opts: &RefsOpts,
    site_filter: Option<&str>,
    lang_mask: u64,
    ignore_case: bool,
    limit: Option<usize>,
    token_budget: Option<usize>,
    tty: bool,
) -> Result<(String, bool, bool), IndexCorruptError> {
    let (path_opt, qual_opt, base_name) = parse_qualified_or_path_query(&opts.symbol);
    let mut all_defs = find_ranked_defs_ext(idx, &opts.symbol, ignore_case)?;
    if lang_mask != u64::MAX {
        all_defs.retain(|d| file_matches_lang(&d.file, lang_mask));
    }
    let filter_ref_sites_by_path: Option<&str> = if let Some(sf) = site_filter {
        Some(sf)
    } else if all_defs.is_empty() {
        path_opt
    } else {
        None
    };
    let defs: Vec<DefMatch> = if let Some(sf) = site_filter {
        all_defs
            .iter()
            .filter(|d| idx.str_span(d.file.path).is_ok_and(|p| path_matches_filter(p, sf)))
            .cloned()
            .collect()
    } else {
        all_defs.clone()
    };
    let path_exists_when_empty = if let Some(pf) = path_opt
        && all_defs.is_empty()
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
        if !ignore_case {
            idx.lookup_refs_by_name(base_name, &mut ref_ids)?;
            // If exact ref lookup found 0 hits, check all distinct canonical symbol names
            // resolved in `all_defs` (e.g. `zmap refs mappedindex` -> `MappedIndex`, `_eval_claim`).
            if ref_ids.is_empty() {
                let mut seen_canon: Vec<&str> = Vec::new();
                for d in &all_defs {
                    let canon = strip_raw_ident(idx.str_span(d.sym.name)?);
                    if canon != base_name && !seen_canon.contains(&canon) {
                        seen_canon.push(canon);
                        idx.lookup_refs_by_name(canon, &mut ref_ids)?;
                        if seen_canon.len() >= 8 {
                            break;
                        }
                    }
                }
            }
        }
        if (ignore_case || ref_ids.is_empty()) && !base_name.is_empty() {
            let total_refs = idx.ref_count();
            for rid in 0..total_refs {
                let r = idx.rref(rid)?;
                if strip_raw_ident(idx.str_span(r.name())?).eq_ignore_ascii_case(base_name) {
                    ref_ids.push(rid);
                }
            }
            if ref_ids.is_empty() {
                let norm_q = norm_ident_alnum_lower(base_name);
                if norm_q.len() >= 3 {
                    for rid in 0..total_refs {
                        let r = idx.rref(rid)?;
                        let r_name = strip_raw_ident(idx.str_span(r.name())?);
                        if norm_ident_alnum_lower(r_name) == norm_q {
                            ref_ids.push(rid);
                        }
                    }
                }
                if ref_ids.is_empty()
                    && all_defs.is_empty()
                    && qual_opt.is_none()
                    && norm_q.len() >= 6
                {
                    let q_words = split_ident_words(base_name);
                    if q_words.len() >= 2 {
                        for rid in 0..total_refs {
                            let r = idx.rref(rid)?;
                            let r_name = strip_raw_ident(idx.str_span(r.name())?);
                            let r_words = split_ident_words(r_name);
                            if r_words.len() < q_words.len() {
                                continue;
                            }
                            let mut ri = 0usize;
                            let mut all_ok = true;
                            for qw in &q_words {
                                while ri < r_words.len() && r_words[ri] != *qw {
                                    ri += 1;
                                }
                                if ri == r_words.len() {
                                    all_ok = false;
                                    break;
                                }
                                ri += 1;
                            }
                            if all_ok {
                                ref_ids.push(rid);
                            }
                        }
                    }
                }
            }
        }
    }

    let inferred_scope: Option<String> = if let Some(q) = qual_opt {
        Some(q.to_string())
    } else if path_opt.is_some() && !all_defs.is_empty() {
        let first_sc = strip_raw_ident(idx.str_span(all_defs[0].sym.scope)?);
        let mut uniform = !first_sc.is_empty();
        for d in &all_defs[1..] {
            if !strip_raw_ident(idx.str_span(d.sym.scope)?).eq_ignore_ascii_case(first_sc) {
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
    let mut hidden_test_caller_cnt = 0usize;

    for rid in ref_ids {
        let r = idx.rref(rid)?;
        let is_test = (r.flags() & REF_FLAG_TEST) != 0;
        let rf = idx.file(r.file_id)?;
        if !file_matches_lang(&rf, lang_mask) {
            continue;
        }
        let r_name = strip_raw_ident(idx.str_span(r.name())?);
        if !ignore_case
            && qual_opt.is_some()
            && base_name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
            && r_name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        {
            continue;
        }
        let qual = strip_raw_ident(idx.str_span(r.qualifier())?);
        if let Some(ref q) = inferred_scope
            && matches!(r.ref_kind(), RefKind::Call | RefKind::TypeRef)
            && is_conflicting_call_qualifier(base_name, q, qual, r.flags(), &known_scopes)
        {
            continue;
        }
        let path = idx.str_span(rf.path)?;
        if let Some(sf) = filter_ref_sites_by_path
            && !path_matches_filter(path, sf)
        {
            continue;
        }
        if opts.no_tests && is_test {
            if matches!(r.ref_kind(), RefKind::Call | RefKind::TypeRef | RefKind::Import) {
                hidden_test_caller_cnt += 1;
            }
            continue;
        }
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

    let has_non_import_callers = callers_prod.iter().any(|r| r.kind != RefKind::Import)
        || (!opts.no_tests && callers_test.iter().any(|r| r.kind != RefKind::Import));
    let had_any_indexed_callers =
        !callers_prod.is_empty() || (!opts.no_tests && !callers_test.is_empty());

    // Zero-cost-on-hit SIMD-lexer fallback when `DiskSym` + `DiskRef` have 0 non-import refs
    // (fields, enum variants, module dicts/vars, or imported functions/callbacks passed without `()`).
    if let Some(ws_info) = ws
        && path_exists_when_empty
        && (!opts.impls_only || opts.callers_only)
        && token_budget != Some(0)
        && limit != Some(0)
        && impls.is_empty()
        && reexports.is_empty()
        && !has_non_import_callers
        && (all_defs.is_empty()
            || all_defs.iter().all(|d| {
                matches!(
                    d.sym.sym_kind(),
                    SymKind::Function
                        | SymKind::Method
                        | SymKind::Constructor
                        | SymKind::Macro
                        | SymKind::Constant
                        | SymKind::Field
                        | SymKind::Event
                        | SymKind::ErrorDef
                        | SymKind::Modifier
                        | SymKind::Endpoint
                )
            }))
        && let Some(fb) = refs_fallback::try_find_unindexed_code_refs(
            ws_info,
            idx,
            opts,
            site_filter,
            lang_mask,
            ignore_case,
            limit,
            token_budget,
            &all_defs,
            tty,
        )?
        && (!had_any_indexed_callers || fb.1)
    {
        return Ok(fb);
    }

    let mut visible_defs: Vec<&DefMatch> = defs
        .iter()
        .filter(|d| {
            !opts.no_tests
                || ((d.sym.flags & SYM_FLAG_TEST) == 0 && (d.file.flags & FILE_FLAG_TEST) == 0)
        })
        .collect();
    let primary_def =
        visible_defs.first().copied().or_else(|| defs.first()).or_else(|| all_defs.first());

    let budget_item_cap = token_budget.map(|b| if b == 0 { 0 } else { (b / 12).max(1) });
    let eff_limit = match (limit, budget_item_cap) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let total_before_cap = (if show_defs { visible_defs.len() + reexports.len() } else { 0 })
        + (if show_impls { impls.len() } else { 0 })
        + (if show_callers {
            callers_prod.len() + if opts.no_tests { 0 } else { callers_test.len() }
        } else {
            0
        });
    if let Some(mut rem_items) = eff_limit {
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
    let total_after_cap = (if show_defs { visible_defs.len() + reexports.len() } else { 0 })
        + (if show_impls { impls.len() } else { 0 })
        + (if show_callers {
            callers_prod.len() + if opts.no_tests { 0 } else { callers_test.len() }
        } else {
            0
        });
    let omitted_by_budget =
        if token_budget.is_some() { total_before_cap.saturating_sub(total_after_cap) } else { 0 };

    let matched_rows = (show_defs && (!visible_defs.is_empty() || !reexports.is_empty()))
        || (show_impls && !impls.is_empty())
        || (show_callers
            && (!callers_prod.is_empty() || (!opts.no_tests && !callers_test.is_empty())));
    // When `--callers` or `--impls` is requested on a symbol that provably EXISTS in `visible_defs`
    // and has 0 matching callers/impls, keep standard Unix exit code `1` (`found_any = false`) while
    // emitting an authoritative 1-line leaf message and marking `sym_known = true` for telemetry!
    let proven_leaf_def = (!matched_rows
        && (any_filter || opts.no_tests)
        && token_budget != Some(0)
        && limit != Some(0))
    .then_some(primary_def)
    .flatten();
    let found_any = matched_rows;
    let sym_known = matched_rows || proven_leaf_def.is_some();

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
        return Ok((out, found_any, sym_known));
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
    if omitted_by_budget > 0 {
        let _ = writeln!(out, "  ... {omitted_by_budget} more refs omitted (--budget)");
    }
    if let Some(d0) = proven_leaf_def {
        let d0_path = idx.str_span(d0.file.path)?;
        let d0_name = idx.str_span(d0.sym.name)?;
        let d0_ln = d0.sym.decl_line;
        if !any_filter && opts.no_tests {
            let _ = writeln!(
                out,
                "No non-test definitions or callers found for {} (test-only symbol defined at {}:{d0_ln}).",
                disp(d0_name, tty),
                disp(d0_path, tty),
            );
        } else if show_callers && !show_impls {
            if opts.no_tests && hidden_test_caller_cnt > 0 {
                let _ = writeln!(
                    out,
                    "No production callers found for {} ({hidden_test_caller_cnt} test caller(s) hidden by --no-tests; defined at {}:{d0_ln}).",
                    disp(d0_name, tty),
                    disp(d0_path, tty),
                );
            } else {
                let _ = writeln!(
                    out,
                    "No callers found for {} (defined at {}:{d0_ln}).",
                    disp(d0_name, tty),
                    disp(d0_path, tty),
                );
            }
        } else if show_impls && !show_callers {
            let _ = writeln!(
                out,
                "No implementations found for {} (defined at {}:{d0_ln}).",
                disp(d0_name, tty),
                disp(d0_path, tty),
            );
        } else {
            let _ = writeln!(
                out,
                "No callers or implementations found for {} (defined at {}:{d0_ln}).",
                disp(d0_name, tty),
                disp(d0_path, tty),
            );
        }
    }
    Ok((out, found_any, sym_known))
}
