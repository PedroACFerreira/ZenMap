//! Zero-comment / zero-string SIMD-lexer fallback for `zmap refs` when prebuilt `DiskSym` + `DiskRef`
//! miss unindexed struct/class/interface fields, enum variants, module-level dicts/variables, or
//! functions/callbacks passed by value without `()`.

use std::fmt::Write as _;

use crate::{
    git::WorkspaceInfo,
    index::format::{DiskSym, FILE_FLAG_TEST, IndexCorruptError, MappedIndex},
    model::{Lang, REF_FLAG_STATIC_PATH, SYM_FLAG_TEST, SymKind},
    scan::{LexScratch, TKind, TOK_FLAG_FAT_ARROW, Tok, tokenize},
    simd::{SimdTier, active_tier, build_line_offsets, find_byte1, find_byte2},
    sys::{self, MAX_SOURCE_FILE_BYTES},
};

use super::{
    DefMatch, RefsOpts, disp, file_matches_lang, is_conflicting_call_qualifier, jput,
    norm_ident_alnum_lower, parse_qualified_or_path_query, path_matches_filter, split_ident_words,
    strip_raw_ident,
};

const MAX_FALLBACK_SCAN_FILES: usize = 512;
const MAX_FALLBACK_SCAN_BYTES: usize = 16 * 1024 * 1024;

struct FallbackDef {
    path: String,
    line: u32,
    kind_label: &'static str,
    scope: String,
    name: String,
    sig: String,
    is_test: bool,
}

struct RawUsageHit {
    path: String,
    lang: u8,
    line: u32,
    enclosing_scope: String,
    enclosing: String,
    qual: String,
    has_dot: bool,
    is_static_path: bool,
    tok_starts_lower: bool,
    is_test: bool,
}

#[inline]
fn is_noise_keyword(s: &str) -> bool {
    matches!(
        s,
        "if" | "in"
            | "as"
            | "is"
            | "or"
            | "fn"
            | "do"
            | "go"
            | "for"
            | "let"
            | "mut"
            | "pub"
            | "mod"
            | "use"
            | "ref"
            | "box"
            | "dyn"
            | "impl"
            | "enum"
            | "type"
            | "move"
            | "else"
            | "loop"
            | "true"
            | "false"
            | "self"
            | "Self"
            | "this"
            | "null"
            | "None"
            | "True"
            | "False"
            | "void"
            | "bool"
            | "char"
            | "u8"
            | "i8"
            | "u16"
            | "i16"
            | "u32"
            | "i32"
            | "u64"
            | "i64"
            | "u128"
            | "i128"
            | "usize"
            | "isize"
            | "f32"
            | "f64"
            | "str"
            | "int"
            | "float"
            | "async"
            | "await"
            | "break"
            | "const"
            | "class"
            | "crate"
            | "match"
            | "super"
            | "trait"
            | "union"
            | "where"
            | "while"
            | "yield"
            | "return"
            | "static"
            | "struct"
            | "switch"
            | "import"
            | "export"
            | "default"
            | "def"
            | "from"
            | "pass"
            | "with"
            | "elif"
            | "raise"
            | "try"
            | "except"
            | "finally"
            | "lambda"
            | "global"
            | "nonlocal"
            | "assert"
            | "del"
            | "not"
            | "and"
            | "package"
            | "func"
            | "interface"
            | "select"
            | "defer"
            | "chan"
            | "map"
            | "var"
            | "case"
            | "continue"
            | "goto"
            | "public"
            | "private"
            | "protected"
            | "final"
            | "abstract"
            | "extends"
            | "implements"
            | "throws"
            | "throw"
            | "new"
            | "typeof"
            | "instanceof"
            | "readonly"
            | "string"
            | "number"
            | "boolean"
            | "any"
            | "unknown"
            | "never"
            | "undefined"
    )
}

#[inline]
fn contains_bytes_simd(hay: &[u8], needle: &[u8], tier: SimdTier) -> bool {
    if needle.is_empty() {
        return true;
    }
    if hay.len() < needle.len() {
        return false;
    }
    let b0 = needle[0];
    let last = hay.len() - needle.len() + 1;
    let mut pos = 0usize;
    while pos < last {
        let rel = find_byte1(&hay[pos..last], b0, tier);
        if rel >= last - pos {
            return false;
        }
        let p = pos + rel;
        if &hay[p..p + needle.len()] == needle {
            return true;
        }
        pos = p + 1;
    }
    false
}

#[inline]
fn contains_ascii_icase_simd(hay: &[u8], needle: &[u8], tier: SimdTier) -> bool {
    if needle.is_empty() {
        return true;
    }
    if hay.len() < needle.len() {
        return false;
    }
    let lo = needle[0].to_ascii_lowercase();
    let hi = needle[0].to_ascii_uppercase();
    let last = hay.len() - needle.len() + 1;
    let mut pos = 0usize;
    while pos < last {
        let rel = if lo == hi {
            find_byte1(&hay[pos..last], lo, tier)
        } else {
            find_byte2(&hay[pos..last], lo, hi, tier)
        };
        if rel >= last - pos {
            return false;
        }
        let p = pos + rel;
        if hay[p..p + needle.len()].eq_ignore_ascii_case(needle) {
            return true;
        }
        pos = p + 1;
    }
    false
}

#[inline]
fn line_of_byte(line_offs: &[u32], byte_off: u32) -> u32 {
    line_offs.partition_point(|&o| o <= byte_off).max(1) as u32
}

#[inline]
fn trimmed_code_line(src: &[u8], line_offs: &[u32], ln: u32) -> String {
    if line_offs.is_empty() || ln == 0 {
        return String::new();
    }
    let idx = (ln - 1) as usize;
    if idx >= line_offs.len() {
        return String::new();
    }
    let bs = line_offs[idx] as usize;
    let be = line_offs.get(idx + 1).map_or(src.len(), |&o| o as usize);
    let raw = std::str::from_utf8(&src[bs..be]).unwrap_or("").trim();
    let no_comment = raw.split("//").next().unwrap_or(raw).trim().trim_end_matches(',').trim();
    if no_comment.len() > 160 {
        let mut cut = 157usize;
        while cut > 0 && !no_comment.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...", &no_comment[..cut])
    } else {
        no_comment.to_string()
    }
}

#[inline]
fn is_type_container(k: SymKind) -> bool {
    matches!(
        k,
        SymKind::Struct
            | SymKind::Class
            | SymKind::Interface
            | SymKind::Trait
            | SymKind::Enum
            | SymKind::Union
            | SymKind::Contract
            | SymKind::Table
    )
}

#[inline]
fn is_callable_or_value_sym(k: SymKind) -> bool {
    matches!(
        k,
        SymKind::Function
            | SymKind::Method
            | SymKind::Constructor
            | SymKind::Macro
            | SymKind::Constant
            | SymKind::Modifier
            | SymKind::Endpoint
    )
}

/// Checks whether `toks[i]` on `ln` (directly inside `ty_sym` and outside any method body)
/// is the declared field or enum-variant identifier rather than a field's RHS type/initializer.
fn classify_member_decl(
    src: &[u8],
    toks: &[Tok],
    line_offs: &[u32],
    i: usize,
    ln: u32,
    lang: Lang,
    ty_kind: SymKind,
) -> Option<&'static str> {
    if i > 0 && matches!(toks[i - 1].kind, TKind::Dot | TKind::Colon2) {
        return None;
    }
    // Inspect tokens on the same source line before and after `toks[i]`
    let mut k = i;
    let mut saw_colon_or_eq_before = false;
    let mut ident_before_on_line = false;
    while k > 0 {
        k -= 1;
        if line_of_byte(line_offs, toks[k].off) != ln {
            break;
        }
        match toks[k].kind {
            TKind::Colon | TKind::Eq | TKind::Arrow => saw_colon_or_eq_before = true,
            TKind::Ident => {
                let w = toks[k].slice(src);
                if !matches!(
                    w,
                    b"pub"
                        | b"crate"
                        | b"super"
                        | b"mut"
                        | b"readonly"
                        | b"public"
                        | b"private"
                        | b"protected"
                        | b"static"
                        | b"final"
                        | b"volatile"
                        | b"transient"
                        | b"const"
                        | b"var"
                        | b"let"
                ) {
                    ident_before_on_line = true;
                }
            }
            _ => {}
        }
    }
    if saw_colon_or_eq_before {
        return None;
    }

    if ty_kind == SymKind::Enum {
        return Some("variant");
    }

    let next_on_line =
        toks.get(i + 1).filter(|t| line_of_byte(line_offs, t.off) == ln).map(|t| (t.kind, t));
    let next2_kind =
        toks.get(i + 2).filter(|t| line_of_byte(line_offs, t.off) == ln).map(|t| t.kind);

    match lang {
        Lang::Rust | Lang::Python | Lang::TypeScript | Lang::Tsx | Lang::JavaScript => {
            match next_on_line {
                Some((TKind::Colon | TKind::Eq | TKind::Semi, _)) => Some("field"),
                Some((TKind::Other | TKind::Bang, tk))
                    if matches!(tk.slice(src), b"?" | b"!")
                        && matches!(next2_kind, Some(TKind::Colon | TKind::Eq | TKind::Semi)) =>
                {
                    Some("field")
                }
                _ => None,
            }
        }
        Lang::Go => (!ident_before_on_line && next_on_line.is_some()).then_some("field"),
        Lang::C | Lang::Cpp | Lang::Java | Lang::Solidity => {
            if ident_before_on_line
                && matches!(
                    next_on_line.map(|x| x.0),
                    Some(TKind::Semi | TKind::Eq | TKind::Comma | TKind::LBrack | TKind::Colon)
                )
            {
                Some("field")
            } else {
                None
            }
        }
        Lang::Sql => (!ident_before_on_line && next_on_line.is_some()).then_some("field"),
    }
}

/// Checks whether `toks[i]` on `ln` at module top level (or nested `def`/`function`) is a declaration.
fn classify_unindexed_decl(
    src: &[u8],
    toks: &[Tok],
    line_offs: &[u32],
    i: usize,
    ln: u32,
    at_top_level: bool,
) -> Option<&'static str> {
    if i > 0 && matches!(toks[i - 1].kind, TKind::Dot | TKind::Colon2) {
        return None;
    }
    if i > 0
        && toks[i - 1].kind == TKind::Ident
        && matches!(toks[i - 1].slice(src), b"def" | b"fn" | b"func" | b"function")
    {
        return Some("fn");
    }
    if !at_top_level {
        return None;
    }
    // Check nothing invalid precedes `toks[i]` on this top-level line
    let mut k = i;
    while k > 0 {
        k -= 1;
        if line_of_byte(line_offs, toks[k].off) != ln {
            break;
        }
        match toks[k].kind {
            TKind::Ident
                if matches!(
                    toks[k].slice(src),
                    b"export" | b"pub" | b"const" | b"let" | b"var" | b"static" | b"final"
                ) => {}
            _ => return None,
        }
    }
    // Must be followed on the same line by `= ...` (single `=`) or `: Type = ...`
    let mut m = i + 1;
    if m < toks.len() && line_of_byte(line_offs, toks[m].off) == ln && toks[m].kind == TKind::Colon
    {
        m += 1;
        while m < toks.len()
            && line_of_byte(line_offs, toks[m].off) == ln
            && toks[m].kind != TKind::Eq
        {
            m += 1;
        }
    }
    if let Some(eq_tok) = toks.get(m)
        && line_of_byte(line_offs, eq_tok.off) == ln
        && eq_tok.kind == TKind::Eq
        && eq_tok.len == 1
        && src.get(eq_tok.off as usize + 1) != Some(&b'=')
        && (eq_tok.off == 0 || !matches!(src[(eq_tok.off - 1) as usize], b'!' | b'<' | b'>' | b'='))
    {
        return Some("var");
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn try_find_unindexed_code_refs(
    ws: &WorkspaceInfo,
    idx: &MappedIndex,
    opts: &RefsOpts,
    site_filter: Option<&str>,
    lang_mask: u64,
    ignore_case: bool,
    limit: Option<usize>,
    token_budget: Option<usize>,
    existing_defs: &[DefMatch],
    tty: bool,
) -> Result<Option<(String, bool, bool)>, IndexCorruptError> {
    let (path_opt, qual_opt, base_name) = parse_qualified_or_path_query(&opts.symbol);
    if base_name.len() < 2
        || (qual_opt.is_none() && existing_defs.is_empty() && is_noise_keyword(base_name))
    {
        return Ok(None);
    }

    let all_files = idx.all_files()?;
    if let Some(pf) = path_opt
        && existing_defs.is_empty()
    {
        let mut any_file = false;
        for df in all_files {
            if path_matches_filter(idx.str_span(df.path)?, pf) {
                any_file = true;
                break;
            }
        }
        if !any_file {
            return Ok(None);
        }
    }

    // Prioritize: (1) `site_filter` / `path_opt` / defining files + 1-hop reverse importers,
    // (2) highest-PageRank (`rank_score`) production files, (3) test files.
    let mut priority_fids: Vec<u32> = Vec::new();
    for d in existing_defs {
        let dfid = d.sym.file_id;
        if !priority_fids.contains(&dfid) {
            priority_fids.push(dfid);
        }
        if let Ok(edges) = idx.reverse_importers_of(dfid) {
            for e in edges {
                if !priority_fids.contains(&e.from_file) && priority_fids.len() < 128 {
                    priority_fids.push(e.from_file);
                }
            }
        }
    }
    let mut scored_fids: Vec<(i32, u32)> = Vec::with_capacity(all_files.len());
    for (fid_usize, df) in all_files.iter().enumerate() {
        if !file_matches_lang(df, lang_mask) {
            continue;
        }
        let fid = fid_usize as u32;
        let rel = idx.str_span(df.path)?;
        let is_t = (df.flags & FILE_FLAG_TEST) != 0;
        let site_ok = site_filter.is_none_or(|sf| path_matches_filter(rel, sf));
        let path_ok = path_opt.is_some_and(|pf| path_matches_filter(rel, pf));
        let is_prio = priority_fids.contains(&fid);
        if site_filter.is_some() && !site_ok && !is_prio {
            continue;
        }
        let mut prio = df.pagerank_milli.min(20_000) as i32;
        if site_filter.is_some() && site_ok {
            prio += 50_000;
        }
        if path_ok {
            prio += 40_000;
        }
        if is_prio {
            prio += 30_000;
        }
        if is_t {
            prio -= 20_000;
        }
        scored_fids.push((prio, fid));
    }
    scored_fids.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let cand_fids: Vec<u32> =
        scored_fids.into_iter().take(MAX_FALLBACK_SCAN_FILES).map(|(_, f)| f).collect();
    if cand_fids.is_empty() {
        return Ok(None);
    }

    let mut def_rows: Vec<FallbackDef> = Vec::with_capacity(existing_defs.len().max(2));
    let mut known_scopes: Vec<String> = Vec::new();
    for d in existing_defs {
        let p = idx.str_span(d.file.path)?.to_string();
        let sc = strip_raw_ident(idx.str_span(d.sym.scope)?).to_string();
        let nm = strip_raw_ident(idx.str_span(d.sym.name)?).to_string();
        let sig = idx.str_span(d.sym.sig)?.to_string();
        if !sc.is_empty() && !known_scopes.iter().any(|x| x == &sc) {
            known_scopes.push(sc.clone());
        }
        def_rows.push(FallbackDef {
            path: p,
            line: d.sym.decl_line,
            kind_label: d.sym.sym_kind().label(),
            scope: sc,
            name: nm,
            sig,
            is_test: (d.sym.flags & SYM_FLAG_TEST) != 0 || (d.file.flags & FILE_FLAG_TEST) != 0,
        });
    }

    // Target canonical identifier names to match: `base_name` plus any resolved `existing_defs` names.
    let mut target_names: Vec<String> = vec![base_name.to_string()];
    for d in &def_rows {
        if !target_names.iter().any(|t| t == &d.name) && target_names.len() < 8 {
            target_names.push(d.name.clone());
        }
    }

    let tier = active_tier();
    let rh = sys::RootDirHandle::open(&ws.root);
    let mut src_buf = Vec::new();
    let mut line_offs = Vec::new();
    let mut lex = LexScratch::new();
    let norm_q = norm_ident_alnum_lower(base_name);
    let words = split_ident_words(base_name);
    let longest_word: &[u8] =
        words.iter().max_by_key(|w| w.len()).map_or(base_name.as_bytes(), |w| w.as_bytes());

    let mut raw_hits: Vec<RawUsageHit> = Vec::new();

    // Pass 0 = exact (`!ignore_case`), Pass 1 = case-insensitive / `_`+camelCase normalized fallback
    let start_pass = usize::from(ignore_case);
    for pass in start_pass..=1 {
        if pass == 1 && (!def_rows.is_empty() || !raw_hits.is_empty()) && !ignore_case {
            break;
        }
        if pass == 1 && !ignore_case && norm_q.len() < 3 {
            break;
        }
        let mut bytes_scanned = 0usize;
        for &fid in &cand_fids {
            if bytes_scanned >= MAX_FALLBACK_SCAN_BYTES {
                break;
            }
            let df = idx.file(fid)?;
            let Some(lang) = Lang::from_u8(df.lang) else {
                continue;
            };
            let rel = idx.str_span(df.path)?;
            if rh.read_rel_bounded_into(rel, MAX_SOURCE_FILE_BYTES, &mut src_buf).is_err()
                || src_buf.is_empty()
            {
                continue;
            }
            bytes_scanned += src_buf.len();

            // Ultra-fast SIMD byte pre-filter before running line-offset or token lexing!
            let might_match = if pass == 0 {
                target_names.iter().any(|tn| contains_bytes_simd(&src_buf, tn.as_bytes(), tier))
            } else if ignore_case {
                target_names
                    .iter()
                    .any(|tn| contains_ascii_icase_simd(&src_buf, tn.as_bytes(), tier))
            } else {
                longest_word.len() >= 2 && contains_ascii_icase_simd(&src_buf, longest_word, tier)
            };
            if !might_match {
                continue;
            }

            build_line_offsets(&src_buf, tier, &mut line_offs);
            if line_offs.is_empty() {
                continue;
            }
            tokenize(&src_buf, lang, tier, &mut lex);
            let file_syms = idx.file_syms(&df)?;
            let file_is_test = (df.flags & FILE_FLAG_TEST) != 0;

            let mut skip_decl_line = 0u32;
            let mut last_hit_line = 0u32;

            for i in 0..lex.toks.len() {
                let tk = lex.toks[i];
                if tk.kind != TKind::Ident {
                    continue;
                }
                let Ok(raw_s) = std::str::from_utf8(tk.slice(&src_buf)) else {
                    continue;
                };
                let tok_name = strip_raw_ident(raw_s);
                let matched_ident = if pass == 0 {
                    target_names.iter().any(|tn| tn == tok_name)
                } else if ignore_case {
                    target_names.iter().any(|tn| tn.eq_ignore_ascii_case(tok_name))
                } else {
                    norm_ident_alnum_lower(tok_name) == norm_q
                };
                if !matched_ident {
                    continue;
                }

                let ln = line_of_byte(&line_offs, tk.off);
                if ln == skip_decl_line {
                    continue;
                }

                // Skip any already-indexed `DiskSym` declaration line for this symbol!
                if file_syms.iter().any(|s| {
                    s.decl_line == ln
                        && idx.str_span(s.name).is_ok_and(|sn| {
                            let sc = strip_raw_ident(sn);
                            sc == tok_name
                                || (pass == 1
                                    && (sc.eq_ignore_ascii_case(tok_name)
                                        || norm_ident_alnum_lower(sc) == norm_q))
                        })
                }) {
                    skip_decl_line = ln;
                    continue;
                }

                // Locate enclosing symbols in `file_syms` for scope, test flag, and member-decl check
                let mut inner_sym: Option<&DiskSym> = None;
                let mut enclosing_type: Option<&DiskSym> = None;
                let mut inside_callable = false;
                let mut sym_test = false;
                for s in file_syms {
                    if s.decl_line <= ln && ln <= s.end_line {
                        if (s.flags & SYM_FLAG_TEST) != 0 {
                            sym_test = true;
                        }
                        if is_callable_or_value_sym(s.sym_kind()) {
                            inside_callable = true;
                        }
                        if is_type_container(s.sym_kind()) {
                            let replace_ty = enclosing_type.is_none_or(|prev| {
                                (s.end_line - s.decl_line) <= (prev.end_line - prev.decl_line)
                            });
                            if replace_ty {
                                enclosing_type = Some(s);
                            }
                        }
                        let replace_in = inner_sym.is_none_or(|prev| {
                            (s.end_line - s.decl_line) <= (prev.end_line - prev.decl_line)
                        });
                        if replace_in {
                            inner_sym = Some(s);
                        }
                    }
                }

                // Check if this token is an unindexed member/variant or top-level declaration
                if existing_defs.is_empty() {
                    if !inside_callable
                        && let Some(ty_s) = enclosing_type
                        && (ln > ty_s.decl_line || ln < ty_s.end_line)
                        && let Some(kind_lbl) = classify_member_decl(
                            &src_buf,
                            &lex.toks,
                            &line_offs,
                            i,
                            ln,
                            lang,
                            ty_s.sym_kind(),
                        )
                    {
                        let ty_name = strip_raw_ident(idx.str_span(ty_s.name)?);
                        if !ty_name.is_empty() && !known_scopes.iter().any(|x| x == ty_name) {
                            known_scopes.push(ty_name.to_string());
                        }
                        let qual_ok = qual_opt.is_none_or(|q| {
                            ty_name == q
                                || ty_name.eq_ignore_ascii_case(q)
                                || norm_ident_alnum_lower(ty_name) == norm_ident_alnum_lower(q)
                        });
                        let path_ok = path_opt.is_none_or(|pf| path_matches_filter(rel, pf));
                        skip_decl_line = ln;
                        if qual_ok && path_ok {
                            let clean_ln = trimmed_code_line(&src_buf, &line_offs, ln);
                            let sig = if ty_name.is_empty() {
                                clean_ln
                            } else {
                                format!("{ty_name}.{clean_ln}")
                            };
                            def_rows.push(FallbackDef {
                                path: rel.to_string(),
                                line: ln,
                                kind_label: kind_lbl,
                                scope: ty_name.to_string(),
                                name: tok_name.to_string(),
                                sig,
                                is_test: file_is_test || sym_test,
                            });
                        }
                        continue;
                    }

                    if qual_opt.is_none()
                        && let Some(kind_lbl) = classify_unindexed_decl(
                            &src_buf,
                            &lex.toks,
                            &line_offs,
                            i,
                            ln,
                            inner_sym.is_none(),
                        )
                    {
                        let path_ok = path_opt.is_none_or(|pf| path_matches_filter(rel, pf));
                        skip_decl_line = ln;
                        if path_ok {
                            let sig = trimmed_code_line(&src_buf, &line_offs, ln);
                            def_rows.push(FallbackDef {
                                path: rel.to_string(),
                                line: ln,
                                kind_label: kind_lbl,
                                scope: String::new(),
                                name: tok_name.to_string(),
                                sig,
                                is_test: file_is_test || sym_test,
                            });
                        }
                        continue;
                    }
                }

                if ln == last_hit_line {
                    continue;
                }

                let (enc_scope, enc_name) = if let Some(es) = inner_sym {
                    (idx.str_span(es.scope)?.to_string(), idx.str_span(es.name)?.to_string())
                } else {
                    (String::new(), "<top>".to_string())
                };

                let has_dot = i >= 1
                    && (lex.toks[i - 1].kind == TKind::Dot
                        || (lex.toks[i - 1].kind == TKind::Arrow
                            && (lex.toks[i - 1].flags & TOK_FLAG_FAT_ARROW) == 0));
                let is_static_path = i >= 1 && lex.toks[i - 1].kind == TKind::Colon2;
                let raw_qual = if (has_dot || is_static_path)
                    && i >= 2
                    && lex.toks[i - 2].kind == TKind::Ident
                {
                    std::str::from_utf8(lex.toks[i - 2].slice(&src_buf)).map_or("", strip_raw_ident)
                } else {
                    ""
                };
                let qual = if matches!(raw_qual, "Self" | "self" | "this" | "cls") {
                    enc_scope.clone()
                } else if matches!(raw_qual, "super" | "crate" | "std" | "core") {
                    String::new()
                } else {
                    raw_qual.to_string()
                };

                last_hit_line = ln;
                raw_hits.push(RawUsageHit {
                    path: rel.to_string(),
                    lang: df.lang,
                    line: ln,
                    enclosing_scope: enc_scope,
                    enclosing: enc_name,
                    qual,
                    has_dot,
                    is_static_path,
                    tok_starts_lower: tok_name
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_lowercase),
                    is_test: file_is_test || sym_test,
                });
            }
        }
    }

    let all_def_rows_empty = def_rows.is_empty();
    let inferred_scope: Option<String> = if let Some(q) = qual_opt {
        Some(q.to_string())
    } else if path_opt.is_some() && !def_rows.is_empty() {
        let first_sc = def_rows[0].scope.as_str();
        let uniform = !first_sc.is_empty()
            && def_rows[1..].iter().all(|d| d.scope.eq_ignore_ascii_case(first_sc));
        uniform.then(|| first_sc.to_string())
    } else {
        None
    };
    let is_enum_variant_def =
        !def_rows.is_empty() && def_rows.iter().all(|d| d.kind_label == "variant");

    if let Some(sf) = site_filter {
        def_rows.retain(|d| path_matches_filter(&d.path, sf));
    }

    let filter_sites_by_path: Option<&str> = if let Some(sf) = site_filter {
        Some(sf)
    } else if all_def_rows_empty {
        path_opt
    } else {
        None
    };

    let mut callers_prod: Vec<&RawUsageHit> = Vec::new();
    let mut callers_test: Vec<&RawUsageHit> = Vec::new();
    let mut hidden_test_caller_cnt = 0usize;

    for h in &raw_hits {
        if !ignore_case
            && qual_opt.is_some()
            && base_name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
            && h.tok_starts_lower
        {
            continue;
        }
        if is_enum_variant_def && h.lang == Lang::Rust as u8 && h.has_dot {
            continue;
        }
        if let Some(ref req_sc) = inferred_scope {
            let r_flags =
                if h.is_static_path && !h.qual.is_empty() { REF_FLAG_STATIC_PATH } else { 0 };
            if is_conflicting_call_qualifier(base_name, req_sc, &h.qual, r_flags, &known_scopes) {
                continue;
            }
        }
        if let Some(sf) = filter_sites_by_path
            && !path_matches_filter(&h.path, sf)
        {
            continue;
        }
        if opts.no_tests && h.is_test {
            hidden_test_caller_cnt += 1;
            continue;
        }
        if h.is_test {
            callers_test.push(h);
        } else {
            callers_prod.push(h);
        }
    }

    // If `existing_defs` already existed and fallback STILL found 0 prod/visible callers,
    // return `Ok(None)` so `run_refs` emits its standard indexed result/leaf message verbatim!
    if !existing_defs.is_empty()
        && callers_prod.is_empty()
        && (opts.no_tests || callers_test.is_empty())
    {
        return Ok(None);
    }
    if def_rows.is_empty()
        && callers_prod.is_empty()
        && callers_test.is_empty()
        && hidden_test_caller_cnt == 0
    {
        return Ok(None);
    }

    let any_filter = opts.callers_only || opts.impls_only;
    let show_defs = !any_filter;
    let show_callers = !any_filter || opts.callers_only;

    let mut visible_defs: Vec<&FallbackDef> =
        def_rows.iter().filter(|d| !opts.no_tests || !d.is_test).collect();
    let primary_def = visible_defs.first().copied().or_else(|| def_rows.first());

    let budget_item_cap = token_budget.map(|b| if b == 0 { 0 } else { (b / 12).max(1) });
    let eff_limit = match (limit, budget_item_cap) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let total_before_cap = (if show_defs { visible_defs.len() } else { 0 })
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
        if show_callers {
            let n = take_cap(callers_prod.len(), &mut rem_items);
            callers_prod.truncate(n);
            if !opts.no_tests {
                let nt = take_cap(callers_test.len(), &mut rem_items);
                callers_test.truncate(nt);
            }
        }
    }
    let total_after_cap = (if show_defs { visible_defs.len() } else { 0 })
        + (if show_callers {
            callers_prod.len() + if opts.no_tests { 0 } else { callers_test.len() }
        } else {
            0
        });
    let omitted_by_budget =
        if token_budget.is_some() { total_before_cap.saturating_sub(total_after_cap) } else { 0 };

    let matched_rows = (show_defs && !visible_defs.is_empty())
        || (show_callers
            && (!callers_prod.is_empty() || (!opts.no_tests && !callers_test.is_empty())));
    let proven_leaf_def = (!matched_rows
        && (any_filter || opts.no_tests)
        && token_budget != Some(0)
        && limit != Some(0))
    .then_some(primary_def)
    .flatten();
    let found_any = matched_rows;
    let sym_known = matched_rows || proven_leaf_def.is_some();
    if !found_any && !sym_known {
        return Ok(None);
    }

    if opts.json {
        let write_callers_json = |out: &mut String, rows: &[&RawUsageHit]| {
            for (i, r) in rows.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let enc_full: std::borrow::Cow<'_, str> = if r.enclosing_scope.is_empty() {
                    std::borrow::Cow::Borrowed(&r.enclosing)
                } else {
                    std::borrow::Cow::Owned(format!("{}::{}", r.enclosing_scope, r.enclosing))
                };
                jput!(
                    out,
                    "{\"path\":",
                    (&r.path),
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
                jput!(
                    &mut out,
                    "{\"path\":",
                    (&d.path),
                    [",\"line\":{},\"kind\":\"{}\",\"sig\":", d.line, d.kind_label],
                    (&d.sig),
                    "}"
                );
            }
        }
        out.push_str("],\"reexports\":[],\"implementations\":[],\"callers_prod\":[");
        if show_callers {
            write_callers_json(&mut out, &callers_prod);
        }
        out.push_str("],\"callers_tests\":[");
        if show_callers && !opts.no_tests {
            write_callers_json(&mut out, &callers_test);
        }
        out.push_str("]}\n");
        return Ok(Some((out, found_any, sym_known)));
    }

    let write_callers_text = |out: &mut String, label: &str, rows: &[&RawUsageHit]| {
        if !rows.is_empty() {
            let _ = writeln!(out, "Callers ({label}, {}):", rows.len());
            for r in rows {
                if r.enclosing_scope.is_empty() {
                    let _ = writeln!(
                        out,
                        "  {}:{}\tin {}",
                        disp(&r.path, tty),
                        r.line,
                        disp(&r.enclosing, tty)
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  {}:{}\tin {}::{}",
                        disp(&r.path, tty),
                        r.line,
                        disp(&r.enclosing_scope, tty),
                        disp(&r.enclosing, tty)
                    );
                }
            }
        }
    };

    let mut out = String::with_capacity(512);
    if show_defs && !visible_defs.is_empty() {
        out.push_str("Definitions:\n");
        for d in &visible_defs {
            let _ = writeln!(
                out,
                "  {}:{}\t[{}]\t{}",
                disp(&d.path, tty),
                d.line,
                d.kind_label,
                disp(&d.sig, tty)
            );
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
        if opts.no_tests && hidden_test_caller_cnt > 0 {
            let _ = writeln!(
                out,
                "No production callers found for {} ({hidden_test_caller_cnt} test caller(s) hidden by --no-tests; defined at {}:{}).",
                disp(&d0.name, tty),
                disp(&d0.path, tty),
                d0.line,
            );
        } else if !any_filter && opts.no_tests {
            let _ = writeln!(
                out,
                "No non-test definitions or callers found for {} (test-only symbol defined at {}:{}).",
                disp(&d0.name, tty),
                disp(&d0.path, tty),
                d0.line,
            );
        } else {
            let _ = writeln!(
                out,
                "No callers found for {} (defined at {}:{}).",
                disp(&d0.name, tty),
                disp(&d0.path, tty),
                d0.line,
            );
        }
    }
    Ok(Some((out, found_any, sym_known)))
}
