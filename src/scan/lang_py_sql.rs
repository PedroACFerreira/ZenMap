//! Structural extractors for Python (indentation-paired scopes, `@decorator` routes, docstrings,
//! multiline type hints) and SQL (`CREATE TABLE/VIEW/FUNCTION/TRIGGER/INDEX`, `FROM`/`JOIN`, `$$`).

use crate::{
    auth::fnv1a_64,
    model::{
        ExtractedImport, Lang, ParsedUnit, RefKind, SYM_FLAG_ASYNC, SYM_FLAG_EXPORTED,
        SYM_FLAG_TEST, Span32, SymKind,
    },
    scan::{
        PendingMeta, ScannerScratch, eq_any_icase,
        lang_brace::{ExtractCtx, LocalSet, ScopeFrame, ScopeStack, collect_param_locals},
        lex::{LexScratch, TKind, Tok, tokenize},
        push_http_route, skip_to_semi,
    },
    simd::SimdTier,
};

fn strip_py_quotes(raw: &[u8]) -> &[u8] {
    let mut s = raw;
    while !s.is_empty() && matches!(s[0], b'r' | b'R' | b'u' | b'U' | b'b' | b'B' | b'f' | b'F') {
        s = &s[1..];
    }
    if s.len() >= 6
        && ((s.starts_with(b"\"\"\"") && s.ends_with(b"\"\"\""))
            || (s.starts_with(b"'''") && s.ends_with(b"'''")))
    {
        &s[3..s.len() - 3]
    } else if s.len() >= 3 && (s.starts_with(b"\"\"\"") || s.starts_with(b"'''")) {
        &s[3..]
    } else if s.len() >= 2 && matches!(s[0], b'"' | b'\'') && s[s.len() - 1] == s[0] {
        &s[1..s.len() - 1]
    } else if !s.is_empty() && matches!(s[0], b'"' | b'\'') {
        &s[1..]
    } else {
        s
    }
}

fn is_py_builtin_call(name: &[u8]) -> bool {
    matches!(
        name,
        b"len"
            | b"range"
            | b"print"
            | b"isinstance"
            | b"issubclass"
            | b"super"
            | b"str"
            | b"int"
            | b"float"
            | b"bool"
            | b"list"
            | b"dict"
            | b"set"
            | b"tuple"
            | b"enumerate"
            | b"zip"
            | b"min"
            | b"max"
            | b"sum"
            | b"sorted"
            | b"reversed"
            | b"getattr"
            | b"setattr"
            | b"hasattr"
            | b"open"
            | b"type"
            | b"repr"
            | b"id"
            | b"any"
            | b"all"
    )
}

fn scan_py_body_calls(
    ctx: &mut ExtractCtx<'_>,
    enclosing_sym: u32,
    open_b: usize,
    close_b: usize,
    in_test: bool,
    locals: &mut LocalSet,
) {
    let toks = &ctx.lex.toks;
    let end = close_b.min(toks.len());
    let mut paren_depth = 0u32;
    let mut i = open_b + 1;
    while i < end {
        match toks[i].kind {
            TKind::LParen | TKind::LBrack => {
                paren_depth += 1;
                i += 1;
                continue;
            }
            TKind::RParen | TKind::RBrack => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }
        if toks[i].kind == TKind::Ident && toks[i].slice(ctx.src) == b"class" {
            let mut k = i + 1;
            let k_lim = (k + 512).min(end);
            while k < k_lim && toks[k].kind != TKind::Colon && toks[k].kind != TKind::Newline {
                if toks[k].kind == TKind::LParen
                    && let Some(cp) = ctx.lex.close_of(k)
                {
                    k = cp + 1;
                    continue;
                }
                k += 1;
            }
            if k < end && toks[k].kind == TKind::Colon {
                let mut lb = k + 1;
                while lb < end && toks[lb].kind == TKind::Newline {
                    lb += 1;
                }
                if lb < end
                    && toks[lb].kind == TKind::LBrace
                    && let Some(cb) = ctx.lex.close_of(lb)
                {
                    i = cb + 1;
                    continue;
                }
            }
        } else if toks[i].kind == TKind::Ident && toks[i].slice(ctx.src) == b"def" {
            if i + 1 < end && toks[i + 1].kind == TKind::Ident {
                locals.push(fnv1a_64(toks[i + 1].slice(ctx.src)));
            }
            let mut k = i + 1;
            let k_lim = (k + 512).min(end);
            while k < k_lim && toks[k].kind != TKind::Colon && toks[k].kind != TKind::Newline {
                if toks[k].kind == TKind::LParen
                    && let Some(cp) = ctx.lex.close_of(k)
                {
                    k = cp + 1;
                    continue;
                }
                k += 1;
            }
            i = (k + 1).min(end);
            continue;
        }
        if toks[i].kind == TKind::Ident {
            let ident = toks[i].slice(ctx.src);
            if paren_depth == 0
                && i + 1 < end
                && toks[i + 1].kind == TKind::Eq
                && (i == 0 || toks[i - 1].kind != TKind::Dot)
            {
                locals.push(fnv1a_64(ident));
                i += 2;
                continue;
            }
            if i + 1 < end && toks[i + 1].kind == TKind::LParen && !is_py_builtin_call(ident) {
                let has_dot =
                    i >= 2 && toks[i - 1].kind == TKind::Dot && toks[i - 2].kind != TKind::Dot;
                let (qual, is_attr) = if has_dot && toks[i - 2].kind == TKind::Ident {
                    let q = toks[i - 2].slice(ctx.src);
                    (if matches!(q, b"self" | b"cls") { b"" as &[u8] } else { q }, true)
                } else if has_dot {
                    (b"" as &[u8], true)
                } else {
                    (b"" as &[u8], false)
                };
                if !(!is_attr && qual.is_empty() && locals.contains(&fnv1a_64(ident))) {
                    let ln = ctx.line(toks[i].off);
                    ctx.emit_ref(ident, qual, enclosing_sym, ln, RefKind::Call, in_test);
                }
            }
        }
        i += 1;
    }
}

/// Inspects a Python `:` suite (indented block vs single-line suite), returning
/// `(is_indented, open_tok, close_tok, raw_doc_span, end_line)`.
fn inspect_py_suite(
    ctx: &mut ExtractCtx<'_>,
    colon_idx: usize,
    decl_ln: u32,
) -> (bool, usize, usize, Span32, u32) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut after = colon_idx + 1;
    if after < n && toks[after].kind == TKind::Newline {
        after += 1;
    }
    if after < n && toks[after].kind == TKind::LBrace {
        let ob = after;
        let cb = ctx.lex.close_of(ob).unwrap_or(ob);
        let doc_sp = if ob + 1 < cb && toks[ob + 1].kind == TKind::Str {
            Span32::new(toks[ob + 1].off, toks[ob + 1].len)
        } else {
            Span32::default()
        };
        let last_inner = (ob + 1..cb)
            .rev()
            .find(|&k| !matches!(toks[k].kind, TKind::Newline | TKind::RBrace))
            .unwrap_or(ob);
        let end_byte = toks[last_inner].off + toks[last_inner].len.saturating_sub(1) as u32;
        (true, ob, cb, doc_sp, ctx.line(end_byte).max(decl_ln))
    } else {
        let mut le = colon_idx + 1;
        while le < n && toks[le].kind != TKind::Newline {
            le += 1;
        }
        let doc_sp = if colon_idx + 1 < le && toks[colon_idx + 1].kind == TKind::Str {
            Span32::new(toks[colon_idx + 1].off, toks[colon_idx + 1].len)
        } else {
            Span32::default()
        };
        let last_t = le.saturating_sub(1).max(colon_idx);
        (false, colon_idx, le, doc_sp, ctx.line(toks[last_t].off).max(decl_ln))
    }
}

pub(in crate::scan) fn extract_python(
    src: &[u8],
    rel_slash: &str,
    scratch: &mut ScannerScratch,
    out: &mut ParsedUnit,
) {
    let mut ctx = ExtractCtx {
        src,
        lang: Lang::Python,
        rel_slash,
        lex: &scratch.lex,
        line_offs: &scratch.line_offs,
        out,
        sig_buf: &mut scratch.sig_buf,
        doc_buf: &mut scratch.doc_buf,
        line_hint: 0,
    };
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut scopes = ScopeStack::new();
    let mut meta = PendingMeta::default();
    let mut locals = LocalSet::new();
    let mut i = 0usize;

    while i < n {
        while scopes.last().is_some_and(|s| i >= s.close_tok) {
            scopes.pop();
        }
        let cur_class =
            scopes.iter().rev().find(|s| s.is_type_body).map(|s| s.name).unwrap_or_default();
        let t = toks[i];

        match t.kind {
            TKind::At => {
                let ln = ctx.line(t.off);
                meta.note_attr(ln);
                let mut p = i + 1;
                let mut last_ident: &[u8] = b"";
                while p < n && matches!(toks[p].kind, TKind::Ident | TKind::Dot) {
                    if toks[p].kind == TKind::Ident {
                        last_ident = toks[p].slice(ctx.src);
                    }
                    p += 1;
                }
                if p < n
                    && toks[p].kind == TKind::LParen
                    && let Some(cp) = ctx.lex.close_of(p)
                {
                    if matches!(
                        last_ident,
                        b"get" | b"post" | b"put" | b"delete" | b"patch" | b"route" | b"websocket"
                    ) {
                        for kt in &toks[p + 1..cp] {
                            if kt.kind == TKind::Str {
                                let path_b = strip_py_quotes(kt.slice(ctx.src));
                                if path_b.starts_with(b"/") {
                                    meta.route = push_http_route(last_ident, path_b, ctx.out);
                                }
                                break;
                            }
                        }
                    }
                    i = cp + 1;
                    continue;
                }
                i = p.max(i + 1);
            }
            TKind::Ident => {
                let kw = t.slice(ctx.src);
                let decl_ln = ctx.line(t.off);
                let attr_ln = meta.attr_or(decl_ln);

                if kw == b"from" || kw == b"import" {
                    parse_py_import(&mut ctx, i, &mut i);
                    meta.clear();
                    continue;
                }

                let (is_async, def_idx) = if kw == b"async"
                    && i + 1 < n
                    && toks[i + 1].kind == TKind::Ident
                    && toks[i + 1].slice(ctx.src) == b"def"
                {
                    (true, i + 1)
                } else if kw == b"def" {
                    (false, i)
                } else {
                    (false, usize::MAX)
                };

                if def_idx != usize::MAX
                    && def_idx + 1 < n
                    && toks[def_idx + 1].kind == TKind::Ident
                {
                    let fname = toks[def_idx + 1].slice(ctx.src);
                    let mut q = def_idx + 2;
                    let mut params = None;
                    if q < n
                        && toks[q].kind == TKind::LBrack
                        && let Some(gb) = ctx.lex.close_of(q)
                    {
                        q = gb + 1;
                    }
                    if q < n
                        && toks[q].kind == TKind::LParen
                        && let Some(cp) = ctx.lex.close_of(q)
                    {
                        params = Some((q, cp));
                        q = cp + 1;
                    }
                    let mut colon_idx = None;
                    let base_ln = params.map_or(decl_ln, |(_, cp)| ctx.line(toks[cp].off));
                    let mut max_hdr_ln = base_ln + 15;
                    while q < n && !matches!(toks[q].kind, TKind::Newline | TKind::LBrace) {
                        if toks[q].kind == TKind::Colon {
                            colon_idx = Some(q);
                            break;
                        }
                        if matches!(toks[q].kind, TKind::LBrack | TKind::LParen)
                            && let Some(cb) = ctx.lex.close_of(q)
                        {
                            max_hdr_ln = max_hdr_ln.max(ctx.line(toks[cb].off) + 15);
                            q = cb + 1;
                            continue;
                        }
                        if ctx.line(toks[q].off) > max_hdr_ln {
                            break;
                        }
                        q += 1;
                    }
                    let sig_last = colon_idx.map(|c| c.saturating_sub(1)).unwrap_or(def_idx + 1);
                    let sig_end = toks[sig_last].off + toks[sig_last].len as u32;
                    let is_priv = fname.starts_with(b"_")
                        && !(fname.starts_with(b"__") && fname.ends_with(b"__"));
                    let is_test = fname.starts_with(b"test_")
                        || (cur_class.len > 0 && ctx.out.str_at(cur_class).starts_with("Test"));
                    let mut flags = if !is_priv { SYM_FLAG_EXPORTED } else { 0 };
                    if is_async {
                        flags |= SYM_FLAG_ASYNC;
                    }
                    if is_test {
                        flags |= SYM_FLAG_TEST;
                    }

                    let (doc_sp, end_ln, body, next_pos) = if let Some(ci) = colon_idx {
                        let (_, ob, cb, ds, el) = inspect_py_suite(&mut ctx, ci, decl_ln);
                        (ds, el, Some((ob, cb)), (cb + 1).min(n))
                    } else {
                        (Span32::default(), decl_ln, None, (q + 1).min(n))
                    };

                    let sym_id = ctx.emit_sym(
                        fname,
                        cur_class,
                        t.off,
                        sig_end,
                        doc_sp,
                        meta.route,
                        if cur_class.len > 0 { SymKind::Method } else { SymKind::Function },
                        flags,
                        attr_ln,
                        decl_ln,
                        end_ln,
                        is_test,
                    );
                    if let Some((ob, cb)) = body {
                        locals.clear();
                        if let Some((op, cp)) = params {
                            collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                        }
                        scan_py_body_calls(&mut ctx, sym_id, ob, cb, is_test, &mut locals);
                    }
                    meta.clear();
                    i = next_pos;
                    continue;
                }

                if kw == b"class" && i + 1 < n && toks[i + 1].kind == TKind::Ident {
                    let cname = toks[i + 1].slice(ctx.src);
                    let mut q = i + 2;
                    if q < n
                        && toks[q].kind == TKind::LBrack
                        && let Some(gb) = ctx.lex.close_of(q)
                    {
                        q = gb + 1;
                    }
                    if q < n
                        && toks[q].kind == TKind::LParen
                        && let Some(cp) = ctx.lex.close_of(q)
                    {
                        let mut k = q + 1;
                        while k < cp {
                            if toks[k].kind == TKind::Ident {
                                if k + 1 < cp && toks[k + 1].kind == TKind::Eq {
                                    k += 2;
                                    continue;
                                }
                                let bname = toks[k].slice(ctx.src);
                                if !matches!(bname, b"object" | b"Protocol" | b"ABC" | b"Generic") {
                                    ctx.emit_ref(
                                        bname,
                                        cname,
                                        u32::MAX,
                                        decl_ln,
                                        RefKind::Extends,
                                        false,
                                    );
                                }
                            }
                            if toks[k].kind == TKind::LBrack
                                && let Some(cb) = ctx.lex.close_of(k)
                            {
                                k = cb;
                            }
                            k += 1;
                        }
                        q = cp + 1;
                    }
                    let sig_end =
                        toks[(q - 1).max(i + 1)].off + toks[(q - 1).max(i + 1)].len as u32;
                    while q < n && !matches!(toks[q].kind, TKind::Colon | TKind::Newline) {
                        if ctx.line(toks[q].off) > decl_ln + 3 {
                            break;
                        }
                        q += 1;
                    }
                    let is_test_c = cname.starts_with(b"Test");
                    if q < n && toks[q].kind == TKind::Colon {
                        let (indented, ob, cb, doc_sp, end_ln) =
                            inspect_py_suite(&mut ctx, q, decl_ln);
                        let sp =
                            if indented { ctx.out.push_bytes(cname) } else { Span32::default() };
                        ctx.emit_sym(
                            cname,
                            cur_class,
                            t.off,
                            sig_end,
                            doc_sp,
                            meta.route,
                            SymKind::Class,
                            (if !cname.starts_with(b"_") { SYM_FLAG_EXPORTED } else { 0 })
                                | (if is_test_c { SYM_FLAG_TEST } else { 0 }),
                            attr_ln,
                            decl_ln,
                            end_ln,
                            is_test_c,
                        );
                        if indented {
                            scopes.push(ScopeFrame {
                                close_tok: cb,
                                name: sp,
                                is_test_mod: is_test_c,
                                is_type_body: true,
                                members_exported: false,
                            });
                            i = ob + 1;
                        } else {
                            i = (cb + 1).min(n);
                        }
                    } else {
                        i = (q + 1).min(n);
                    }
                    meta.clear();
                    continue;
                }

                let at_stmt_start = i == 0
                    || matches!(toks[i - 1].kind, TKind::Newline | TKind::LBrace | TKind::RBrace);
                if scopes.is_empty()
                    && at_stmt_start
                    && i + 1 < n
                    && matches!(toks[i + 1].kind, TKind::Eq | TKind::Colon)
                    && kw.len() >= 2
                    && kw.iter().any(|&b| b.is_ascii_uppercase())
                    && kw.iter().all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                {
                    ctx.emit_sym(
                        kw,
                        Span32::default(),
                        t.off,
                        t.off + t.len as u32,
                        Span32::default(),
                        Span32::default(),
                        SymKind::Constant,
                        if !kw.starts_with(b"_") { SYM_FLAG_EXPORTED } else { 0 },
                        decl_ln,
                        decl_ln,
                        decl_ln,
                        false,
                    );
                }
                meta.clear();
                i += 1;
            }
            _ => i += 1,
        }
    }
}

fn parse_py_import(ctx: &mut ExtractCtx<'_>, start: usize, next_i: &mut usize) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    if toks[start].slice(ctx.src) == b"import" {
        let mut p = start + 1;
        let mut mod_buf = Vec::with_capacity(48);
        while p < n && toks[p].kind != TKind::Newline {
            if matches!(toks[p].kind, TKind::Ident | TKind::Dot) {
                if toks[p].kind == TKind::Ident && toks[p].slice(ctx.src) == b"as" && p + 1 < n {
                    let ms = ctx.out.push_bytes(&mod_buf);
                    ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
                    mod_buf.clear();
                    p += 2;
                    continue;
                }
                mod_buf.extend_from_slice(toks[p].slice(ctx.src));
            } else if toks[p].kind == TKind::Comma && !mod_buf.is_empty() {
                let ms = ctx.out.push_bytes(&mod_buf);
                ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
                mod_buf.clear();
            }
            p += 1;
        }
        if !mod_buf.is_empty() {
            let ms = ctx.out.push_bytes(&mod_buf);
            ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
        }
        if p < n && toks[p].kind == TKind::Newline {
            p += 1;
        }
        *next_i = p;
        return;
    }

    let mut p = start + 1;
    let mut mod_buf = Vec::with_capacity(48);
    while p < n && !(toks[p].kind == TKind::Ident && toks[p].slice(ctx.src) == b"import") {
        if matches!(toks[p].kind, TKind::Dot | TKind::Ident) {
            mod_buf.extend_from_slice(toks[p].slice(ctx.src));
        } else {
            break;
        }
        p += 1;
    }
    if p >= n || toks[p].slice(ctx.src) != b"import" {
        *next_i = p.max(start + 1);
        return;
    }
    p += 1;
    let ms = ctx.out.push_bytes(&mod_buf);
    let end_p = if p < n && toks[p].kind == TKind::LParen {
        let cp = ctx.lex.close_of(p).unwrap_or(p);
        p += 1;
        cp + 1
    } else {
        let mut e = p;
        while e < n && toks[e].kind != TKind::Newline {
            e += 1;
        }
        if e < n && toks[e].kind == TKind::Newline { e + 1 } else { e }
    };
    while p < end_p {
        if toks[p].kind == TKind::Star {
            ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
        } else if toks[p].kind == TKind::Ident {
            let im = ctx.out.push_bytes(toks[p].slice(ctx.src));
            if p + 2 < end_p
                && toks[p + 1].kind == TKind::Ident
                && toks[p + 1].slice(ctx.src) == b"as"
                && toks[p + 2].kind == TKind::Ident
            {
                p += 2;
            }
            ctx.out.imports.push(ExtractedImport::new(ms, im));
        }
        p += 1;
    }
    *next_i = end_p.min(n);
}

// ==================== SQL EXTRACTOR ====================
fn clean_sql_ident(raw: &[u8]) -> &[u8] {
    if raw.len() >= 2
        && ((raw[0] == b'"' && raw[raw.len() - 1] == b'"')
            || (raw[0] == b'`' && raw[raw.len() - 1] == b'`')
            || (raw[0] == b'[' && raw[raw.len() - 1] == b']'))
    {
        &raw[1..raw.len() - 1]
    } else {
        raw
    }
}

fn emit_sql_table_ref(
    ctx: &mut ExtractCtx<'_>,
    src: &[u8],
    toks: &[Tok],
    after_kw: usize,
    lim: usize,
    base_off: u32,
    enclosing_sym: u32,
) {
    if after_kw >= lim || toks[after_kw].kind != TKind::Ident {
        return;
    }
    let ri = if after_kw + 2 < lim
        && toks[after_kw + 1].kind == TKind::Dot
        && toks[after_kw + 2].kind == TKind::Ident
    {
        after_kw + 2
    } else {
        after_kw
    };
    let rname = clean_sql_ident(toks[ri].slice(src));
    if !eq_any_icase(rname, &[b"SELECT", b"ONLY", b"DELETE", b"UPDATE", b"CONFLICT"]) {
        let ln = ctx.line(base_off.saturating_add(toks[ri].off));
        ctx.emit_ref(rname, b"", enclosing_sym, ln, RefKind::Call, false);
    }
}

pub(in crate::scan) fn extract_sql(
    src: &[u8],
    rel_slash: &str,
    scratch: &mut ScannerScratch,
    out: &mut ParsedUnit,
) {
    let tier = scratch.tier;
    let sub_lex = &mut scratch.sub_lex;
    let mut ctx = ExtractCtx {
        src,
        lang: Lang::Sql,
        rel_slash,
        lex: &scratch.lex,
        line_offs: &scratch.line_offs,
        out,
        sig_buf: &mut scratch.sig_buf,
        doc_buf: &mut scratch.doc_buf,
        line_hint: 0,
    };
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut meta = PendingMeta::default();
    let mut i = 0usize;

    while i < n {
        let t = toks[i];
        if t.kind == TKind::Doc {
            let ln = ctx.line(t.off);
            meta.note_doc(t, ln);
            i += 1;
            continue;
        }
        if t.kind == TKind::Semi {
            meta.clear();
            i += 1;
            continue;
        }
        if t.kind == TKind::Ident && t.slice(ctx.src).eq_ignore_ascii_case(b"CREATE") {
            let decl_ln = ctx.line(t.off);
            let attr_ln = meta.attr_or(decl_ln);
            let mut p = i + 1;
            while p < n
                && toks[p].kind == TKind::Ident
                && eq_any_icase(
                    toks[p].slice(ctx.src),
                    &[
                        b"OR",
                        b"REPLACE",
                        b"TEMP",
                        b"TEMPORARY",
                        b"UNIQUE",
                        b"MATERIALIZED",
                        b"UNLOGGED",
                    ],
                )
            {
                p += 1;
            }
            if p < n && toks[p].kind == TKind::Ident {
                let obj = toks[p].slice(ctx.src);
                let kind_opt = if obj.eq_ignore_ascii_case(b"TABLE") {
                    Some(SymKind::Table)
                } else if obj.eq_ignore_ascii_case(b"VIEW") {
                    Some(SymKind::View)
                } else if eq_any_icase(obj, &[b"FUNCTION", b"PROCEDURE"]) {
                    Some(SymKind::Function)
                } else if obj.eq_ignore_ascii_case(b"INDEX") {
                    Some(SymKind::SqlIndex)
                } else if obj.eq_ignore_ascii_case(b"TYPE") {
                    Some(SymKind::TypeAlias)
                } else if obj.eq_ignore_ascii_case(b"SCHEMA") {
                    Some(SymKind::Module)
                } else if obj.eq_ignore_ascii_case(b"TRIGGER") {
                    Some(SymKind::Trigger)
                } else {
                    None
                };
                if let Some(kind) = kind_opt {
                    let mut q = p + 1;
                    while q < n
                        && toks[q].kind == TKind::Ident
                        && eq_any_icase(
                            toks[q].slice(ctx.src),
                            &[b"CONCURRENTLY", b"IF", b"NOT", b"EXISTS"],
                        )
                    {
                        q += 1;
                    }
                    if q < n && toks[q].kind == TKind::Ident {
                        if kind == SymKind::SqlIndex
                            && toks[q].slice(ctx.src).eq_ignore_ascii_case(b"ON")
                        {
                            let semi = skip_to_semi(ctx.lex, q + 1, n);
                            scan_sql_refs_in_range(
                                &mut ctx,
                                sub_lex,
                                tier,
                                q,
                                semi,
                                u32::MAX,
                                true,
                            );
                            meta.clear();
                            i = (semi + 1).min(n);
                            continue;
                        }
                        let mut scope_sp = Span32::default();
                        let mut name_tok = toks[q];
                        if q + 2 < n
                            && toks[q + 1].kind == TKind::Dot
                            && toks[q + 2].kind == TKind::Ident
                        {
                            scope_sp = ctx.out.push_bytes(clean_sql_ident(toks[q].slice(ctx.src)));
                            name_tok = toks[q + 2];
                            q += 2;
                        }
                        let sname = clean_sql_ident(name_tok.slice(ctx.src));
                        let mut sig_end = name_tok.off + name_tok.len as u32;
                        if kind == SymKind::Function
                            && q + 1 < n
                            && toks[q + 1].kind == TKind::LParen
                            && let Some(cp) = ctx.lex.close_of(q + 1)
                        {
                            sig_end = toks[cp].off + 1;
                        }
                        let semi = skip_to_semi(ctx.lex, q + 1, n);
                        let end_tok = semi.min(n - 1);
                        let end_ln = ctx
                            .line(toks[end_tok].off + toks[end_tok].len.saturating_sub(1) as u32);
                        let sym_id = ctx.emit_sym(
                            sname,
                            scope_sp,
                            t.off,
                            sig_end,
                            meta.doc,
                            Span32::default(),
                            kind,
                            SYM_FLAG_EXPORTED,
                            attr_ln,
                            decl_ln,
                            end_ln,
                            false,
                        );
                        meta.clear();
                        let cur_fn = if matches!(
                            kind,
                            SymKind::Function
                                | SymKind::View
                                | SymKind::Trigger
                                | SymKind::Table
                                | SymKind::SqlIndex
                        ) {
                            sym_id
                        } else {
                            u32::MAX
                        };
                        scan_sql_refs_in_range(
                            &mut ctx,
                            sub_lex,
                            tier,
                            q + 1,
                            semi,
                            cur_fn,
                            matches!(kind, SymKind::SqlIndex | SymKind::Trigger),
                        );
                        i = (semi + 1).min(n);
                        continue;
                    }
                }
            }
        }
        if t.kind == TKind::Ident
            && eq_any_icase(t.slice(src), &[b"FROM", b"JOIN", b"INTO", b"UPDATE", b"REFERENCES"])
        {
            emit_sql_table_ref(&mut ctx, src, toks, i + 1, n, 0, u32::MAX);
        }
        meta.clear();
        i += 1;
    }
}

fn scan_sql_refs_in_range(
    ctx: &mut ExtractCtx<'_>,
    sub_lex: &mut LexScratch,
    tier: SimdTier,
    start: usize,
    end: usize,
    enclosing_sym: u32,
    allow_on_table: bool,
) {
    let src = ctx.src;
    let toks = &ctx.lex.toks;
    let lim = end.min(toks.len());
    let mut k = start;
    while k < lim {
        if toks[k].kind == TKind::Ident {
            let w = toks[k].slice(src);
            if eq_any_icase(w, &[b"FROM", b"JOIN", b"REFERENCES"])
                || (allow_on_table && w.eq_ignore_ascii_case(b"ON"))
            {
                emit_sql_table_ref(ctx, src, toks, k + 1, lim, 0, enclosing_sym);
            }
        } else if toks[k].kind == TKind::DollarBody {
            let (raw, body_base_off) = if let Ok(sidx) =
                ctx.lex.dollar_spans.binary_search_by_key(&toks[k].off, |&(ds, _)| ds)
                && let &(ds, de) = &ctx.lex.dollar_spans[sidx]
                && (ds as usize) <= (de as usize)
                && (de as usize) <= ctx.src.len()
            {
                (&ctx.src[ds as usize..de as usize], ds)
            } else {
                (toks[k].slice(ctx.src), toks[k].off)
            };
            tokenize(raw, Lang::Sql, tier, sub_lex);
            let itoks = &sub_lex.toks;
            let ilen = itoks.len();
            for m in 0..ilen {
                if itoks[m].kind == TKind::Ident {
                    let iw = itoks[m].slice(raw);
                    if eq_any_icase(iw, &[b"FROM", b"JOIN", b"INTO", b"UPDATE", b"PERFORM"]) {
                        emit_sql_table_ref(
                            ctx,
                            raw,
                            itoks,
                            m + 1,
                            ilen,
                            body_base_off,
                            enclosing_sym,
                        );
                    } else if m + 1 < ilen
                        && itoks[m + 1].kind == TKind::LParen
                        && !eq_any_icase(
                            iw,
                            &[b"COALESCE", b"COUNT", b"SUM", b"NOW", b"VALUES", b"IF", b"RAISE"],
                        )
                    {
                        let ln = ctx.line(body_base_off.saturating_add(itoks[m].off));
                        ctx.emit_ref(
                            clean_sql_ident(iw),
                            b"",
                            enclosing_sym,
                            ln,
                            RefKind::Call,
                            false,
                        );
                    }
                }
            }
        }
        k += 1;
    }
}
