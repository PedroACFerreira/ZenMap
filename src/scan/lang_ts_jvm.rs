//! Structural extractors for TypeScript / TSX / JavaScript, Java, and Solidity.

use crate::{
    model::{
        ExtractedImport, Lang, ParsedUnit, RefKind, SYM_FLAG_ASYNC, SYM_FLAG_EXPORTED, Span32,
        SymKind,
    },
    scan::{
        PendingMeta,
        lang_brace::{
            ExtractCtx, LocalSet, ScopeFrame, ScopeStack, collect_param_locals,
            emit_brace_enum_variants, is_non_call_keyword, scan_body_calls, scan_stmt_calls,
        },
        lex::{LexScratch, TKind, TOK_FLAG_FAT_ARROW, Tok},
        push_http_route, scan_params_to_body, skip_angles, skip_to_semi,
    },
    simd::line_for_offset,
};

fn strip_quotes(raw: &[u8]) -> &[u8] {
    if raw.len() >= 2 && matches!(raw[0], b'"' | b'\'' | b'`') && raw[raw.len() - 1] == raw[0] {
        &raw[1..raw.len() - 1]
    } else if raw.len() >= 3 && raw[0] == b'`' && raw.ends_with(b"${") {
        &raw[1..raw.len() - 2]
    } else if !raw.is_empty() && matches!(raw[0], b'"' | b'\'' | b'`') {
        &raw[1..]
    } else {
        raw
    }
}

/// Skips an optional TypeScript `: ReturnType` annotation after `)` up to `{`, `=>`, `;`, or ASI boundary.
fn skip_ts_return_type(
    lex: &LexScratch,
    src: &[u8],
    toks: &[Tok],
    after_rparen: usize,
    max_line: u32,
    ctx_lines: &[u32],
) -> usize {
    let n = toks.len();
    if after_rparen >= n || toks[after_rparen].kind != TKind::Colon {
        return after_rparen;
    }
    let mut r = after_rparen + 1;
    let r_lim = (r + 512).min(n);
    let mut hint = 0usize;
    while r < r_lim {
        if r > after_rparen + 1 {
            let prev = toks[r - 1];
            let cur = toks[r];
            if cur.kind == TKind::Ident
                && prev.kind != TKind::Dot
                && matches!(
                    cur.slice(src),
                    b"function"
                        | b"class"
                        | b"interface"
                        | b"enum"
                        | b"namespace"
                        | b"type"
                        | b"const"
                        | b"let"
                        | b"var"
                        | b"import"
                        | b"export"
                        | b"declare"
                        | b"public"
                        | b"private"
                        | b"protected"
                        | b"abstract"
                        | b"static"
                        | b"async"
                        | b"return"
                        | b"if"
                        | b"for"
                        | b"while"
                )
            {
                return r;
            }
            let gap_start = (prev.off as usize + prev.len as usize).min(cur.off as usize);
            if src[gap_start..cur.off as usize].contains(&b'\n') {
                let prev_cont = matches!(prev.kind, TKind::Other | TKind::Colon | TKind::Dot)
                    || (prev.kind == TKind::Arrow && (prev.flags & TOK_FLAG_FAT_ARROW) != 0)
                    || (prev.kind == TKind::Ident
                        && matches!(
                            prev.slice(src),
                            b"is"
                                | b"asserts"
                                | b"extends"
                                | b"keyof"
                                | b"typeof"
                                | b"readonly"
                                | b"infer"
                        ));
                let cur_cont = matches!(
                    cur.kind,
                    TKind::Other | TKind::Colon | TKind::Dot | TKind::Semi | TKind::LBrace
                ) || (cur.kind == TKind::Arrow
                    && (cur.flags & TOK_FLAG_FAT_ARROW) != 0)
                    || (cur.kind == TKind::Ident
                        && matches!(cur.slice(src), b"is" | b"asserts" | b"extends"));
                if !prev_cont && !cur_cont {
                    return r;
                }
            }
        }
        match toks[r].kind {
            TKind::Semi | TKind::RBrace => return r,
            TKind::Arrow if (toks[r].flags & TOK_FLAG_FAT_ARROW) != 0 => return r,
            TKind::LBrace => {
                let prev_allows_obj_type = r == after_rparen + 1
                    || toks.get(r - 1).is_some_and(|pt| pt.kind == TKind::Other);
                if prev_allows_obj_type && let Some(cb) = lex.close_of(r) {
                    let next_k = toks.get(cb + 1).map(|t| (t.kind, t.flags));
                    let continues_type = matches!(
                        next_k,
                        Some((TKind::LBrace | TKind::Semi | TKind::LBrack | TKind::Other, _))
                    ) || matches!(
                        next_k,
                        Some((TKind::Arrow, f)) if (f & TOK_FLAG_FAT_ARROW) != 0
                    );
                    if continues_type || r == after_rparen + 1 {
                        r = cb + 1;
                        continue;
                    }
                }
                return r;
            }
            TKind::LParen | TKind::LBrack => {
                if let Some(cb) = lex.close_of(r) {
                    r = cb + 1;
                    if r < n
                        && toks[r].kind == TKind::Arrow
                        && (toks[r].flags & TOK_FLAG_FAT_ARROW) != 0
                    {
                        r += 1;
                    }
                    continue;
                }
            }
            TKind::LAngle => {
                let mut ad = 1u32;
                r += 1;
                while r < r_lim && ad > 0 {
                    match toks[r].kind {
                        TKind::LBrace | TKind::LParen | TKind::LBrack => {
                            if let Some(cb) = lex.close_of(r) {
                                r = cb + 1;
                                continue;
                            }
                        }
                        TKind::LAngle => ad += 1,
                        TKind::RAngle => ad -= 1,
                        TKind::Semi => break,
                        _ => {}
                    }
                    r += 1;
                }
                continue;
            }
            _ => {}
        }
        if line_for_offset(ctx_lines, toks[r].off, &mut hint) > max_line {
            break;
        }
        r += 1;
    }
    r
}

/// Only consumes trailing `TKind::Doc` tokens after a signature when they precede `{` or `;`.
#[inline]
fn skip_doc_before_body_or_semi(toks: &[Tok], r: usize) -> usize {
    let mut rd = r;
    while rd < toks.len() && toks[rd].kind == TKind::Doc {
        rd += 1;
    }
    if rd < toks.len() && matches!(toks[rd].kind, TKind::LBrace | TKind::Semi) { rd } else { r }
}

fn parse_ts_decorator(
    lex: &LexScratch,
    src: &[u8],
    at_idx: usize,
    meta: &mut PendingMeta,
    out: &mut ParsedUnit,
) -> usize {
    let toks = &lex.toks;
    let n = toks.len();
    let mut p = at_idx + 1;
    let mut dec_name: &[u8] = b"";
    while p < n && matches!(toks[p].kind, TKind::Ident | TKind::Dot) {
        if toks[p].kind == TKind::Ident {
            dec_name = toks[p].slice(src);
        }
        p += 1;
    }
    if p < n && toks[p].kind == TKind::LParen {
        let Some(cp) = lex.close_of(p) else {
            return p + 1;
        };
        if matches!(
            dec_name,
            b"Get"
                | b"Post"
                | b"Put"
                | b"Delete"
                | b"Patch"
                | b"GetMapping"
                | b"PostMapping"
                | b"PutMapping"
                | b"DeleteMapping"
                | b"PatchMapping"
                | b"RequestMapping"
        ) {
            for t in &toks[p + 1..cp] {
                if t.kind == TKind::Str {
                    let verb = dec_name.strip_suffix(b"Mapping").unwrap_or(dec_name);
                    let raw_p = strip_quotes(t.slice(src));
                    let norm_p = if raw_p.is_empty() { b"/" as &[u8] } else { raw_p };
                    meta.route = push_http_route(verb, norm_p, out);
                    break;
                }
            }
        }
        return cp + 1;
    }
    p
}

/// Scans `<T>(params): ReturnType` header for both named and anonymous `function` declarations.
fn scan_ts_fn_header(
    ctx: &mut ExtractCtx<'_>,
    start: usize,
    decl_ln: u32,
    stop_comma: bool,
) -> (usize, Option<(usize, usize)>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let lim = if stop_comma { (start + 256).min(n) } else { n };
    let mut r = start;
    let mut params = None;
    let mut max_hdr_ln = decl_ln + 12;
    while r < lim
        && !matches!(toks[r].kind, TKind::LBrace | TKind::Semi)
        && !(stop_comma && toks[r].kind == TKind::Comma)
    {
        if toks[r].kind == TKind::LParen
            && let Some(cp) = ctx.lex.close_of(r)
        {
            if params.is_none() {
                params = Some((r, cp));
                max_hdr_ln = ctx.line(toks[cp].off) + 12;
                r = skip_doc_before_body_or_semi(
                    toks,
                    skip_ts_return_type(ctx.lex, ctx.src, toks, cp + 1, max_hdr_ln, ctx.line_offs),
                );
                break;
            }
            r = cp + 1;
            continue;
        }
        if ctx.line(toks[r].off) > max_hdr_ln {
            break;
        }
        r += 1;
    }
    (r, params)
}

/// Scans `extends` / `implements` / `is` heritage clauses up to `{` across TS, Java, and Solidity.
fn scan_heritage_to_lbrace(
    ctx: &mut ExtractCtx<'_>,
    start: usize,
    limit: usize,
    cname: &[u8],
    decl_ln: u32,
) -> usize {
    let toks = &ctx.lex.toks;
    let lim = limit.min(toks.len());
    let is_sol = ctx.lang == Lang::Solidity;
    let is_java = ctx.lang == Lang::Java;
    let mut q = start;
    let mut rel = 0u8; // 1 = extends/is, 2 = implements
    let mut ad = 0u32;
    while q < lim && toks[q].kind != TKind::LBrace {
        match toks[q].kind {
            TKind::LAngle => ad += 1,
            TKind::RAngle => ad = ad.saturating_sub(1),
            TKind::LParen if is_java || is_sol => {
                if let Some(cp) = ctx.lex.close_of(q) {
                    q = cp + 1;
                    continue;
                }
            }
            TKind::Ident if ad == 0 => match toks[q].slice(ctx.src) {
                b"extends" if !is_sol => rel = 1,
                b"is" if is_sol => rel = 1,
                b"implements" if !is_sol => rel = 2,
                b"permits" if is_java => rel = 0,
                target if rel != 0 => {
                    let rk = if rel == 1 { RefKind::Extends } else { RefKind::Impl };
                    ctx.emit_ref(target, cname, u32::MAX, decl_ln, rk, false);
                }
                _ => {}
            },
            TKind::Semi => break,
            _ => {}
        }
        q += 1;
    }
    q
}

/// Advances across a balanced TS/JS expression up to `;`, `}`, optional `,`, or an ASI line break.
fn skip_ts_asi_expr_ex(
    ctx: &mut ExtractCtx<'_>,
    start: usize,
    mut cur_ln: u32,
    allow_first_nl: bool,
    stop_comma: bool,
) -> usize {
    let lex = ctx.lex;
    let src = ctx.src;
    let toks = &lex.toks;
    let n = toks.len();
    let mut k = start;
    while k < n
        && !matches!(toks[k].kind, TKind::Semi | TKind::RBrace)
        && !(stop_comma && toks[k].kind == TKind::Comma)
    {
        if stop_comma && toks[k].kind == TKind::LAngle {
            let ga = skip_angles(toks, k, (k + 64).min(n));
            if ga > k && toks[ga - 1].kind == TKind::RAngle {
                cur_ln = ctx.line(toks[ga - 1].off + toks[ga - 1].len.saturating_sub(1) as u32);
                k = ga;
                continue;
            }
        }
        if matches!(toks[k].kind, TKind::LParen | TKind::LBrace | TKind::LBrack)
            && let Some(cb) = lex.close_of(k)
        {
            cur_ln = ctx.line(toks[cb].off + toks[cb].len.saturating_sub(1) as u32);
            k = cb + 1;
            continue;
        }
        let next_continues = toks[k].kind == TKind::Dot
            || (toks[k].kind == TKind::Other
                && toks[k].slice(src) == b"?"
                && toks.get(k + 1).map(|t| t.kind) == Some(TKind::Dot))
            || (k > start && toks[k - 1].kind == TKind::Dot);
        if (k > start || !allow_first_nl) && ctx.line(toks[k].off) > cur_ln && !next_continues {
            break;
        }
        cur_ln = ctx.line(toks[k].off + toks[k].len.saturating_sub(1) as u32);
        k += 1;
    }
    k
}

#[inline]
fn skip_ts_asi_expr(
    ctx: &mut ExtractCtx<'_>,
    start: usize,
    cur_ln: u32,
    allow_first_nl: bool,
) -> usize {
    skip_ts_asi_expr_ex(ctx, start, cur_ln, allow_first_nl, false)
}

/// Detects `[async] [<T>] (params) [: Ret] =>` or `[async] ident =>` starting at `rhs_start`.
fn detect_ts_arrow_fn(
    ctx: &mut ExtractCtx<'_>,
    rhs_start: usize,
) -> Option<(bool, (usize, usize), usize)> {
    let lex = ctx.lex;
    let src = ctx.src;
    let toks = &lex.toks;
    let n = toks.len();
    let mut rhs = rhs_start;
    let mut rhs_async = false;
    if rhs < n && toks[rhs].kind == TKind::Ident && toks[rhs].slice(src) == b"async" {
        rhs_async = true;
        rhs += 1;
    }
    if rhs < n && toks[rhs].kind == TKind::LAngle {
        let lim = (rhs + 25).min(n);
        let probe = skip_angles(toks, rhs, lim);
        if probe < lim && toks[probe - 1].kind == TKind::RAngle && toks[probe].kind == TKind::LParen
        {
            rhs = probe;
        }
    }
    if rhs < n
        && toks[rhs].kind == TKind::LParen
        && let Some(cp) = lex.close_of(rhs)
    {
        let close_ln = ctx.line(toks[cp].off);
        let mut fa = skip_ts_return_type(lex, src, toks, cp + 1, close_ln + 6, ctx.line_offs);
        let fa_lim = (fa + 256).min(n);
        while fa < fa_lim
            && !(toks[fa].kind == TKind::Arrow && (toks[fa].flags & TOK_FLAG_FAT_ARROW) != 0)
            && toks[fa].kind != TKind::Semi
            && toks[fa].kind != TKind::LBrace
        {
            if ctx.line(toks[fa].off) > close_ln + 4 {
                break;
            }
            fa += 1;
        }
        (fa < n && toks[fa].kind == TKind::Arrow && (toks[fa].flags & TOK_FLAG_FAT_ARROW) != 0)
            .then_some((rhs_async, (rhs, cp), fa))
    } else if rhs >= 1
        && rhs + 1 < n
        && toks[rhs].kind == TKind::Ident
        && toks[rhs + 1].kind == TKind::Arrow
        && (toks[rhs + 1].flags & TOK_FLAG_FAT_ARROW) != 0
    {
        Some((rhs_async, (rhs - 1, rhs + 1), rhs + 1))
    } else {
        None
    }
}

/// Collects bound identifier token indices from JS/TS `{ a, b: alias, c = def, nested: { d }, ...rest }`
/// and `[first, , second = def, ...others]` destructuring patterns.
fn collect_ts_binding_names(
    lex: &LexScratch,
    open_idx: usize,
    close_idx: usize,
    is_obj: bool,
    depth: u8,
    out: &mut Vec<usize>,
) {
    let toks = &lex.toks;
    let lim = close_idx.min(toks.len());
    let mut seg_s = open_idx + 1;
    while seg_s < lim {
        let mut k = seg_s;
        let mut colon_at: Option<usize> = None;
        let mut saw_eq = false;
        while k < lim && toks[k].kind != TKind::Comma {
            if matches!(toks[k].kind, TKind::LParen | TKind::LBrace | TKind::LBrack)
                && let Some(cb) = lex.close_of(k)
                && cb < lim
            {
                k = cb + 1;
                continue;
            }
            if toks[k].kind == TKind::LAngle {
                let ga = skip_angles(toks, k, lim);
                if ga > k && toks[ga - 1].kind == TKind::RAngle {
                    k = ga;
                    continue;
                }
            }
            if toks[k].kind == TKind::Eq {
                saw_eq = true;
            } else if !saw_eq && colon_at.is_none() && toks[k].kind == TKind::Colon {
                colon_at = Some(k);
            }
            k += 1;
        }
        let seg_e = k;
        if seg_s < seg_e {
            if seg_s + 3 < seg_e
                && toks[seg_s].kind == TKind::Dot
                && toks[seg_s + 1].kind == TKind::Dot
                && toks[seg_s + 2].kind == TKind::Dot
                && toks[seg_s + 3].kind == TKind::Ident
            {
                out.push(seg_s + 3);
            } else if is_obj {
                if let Some(ci) = colon_at {
                    let vs = ci + 1;
                    if vs < seg_e {
                        if toks[vs].kind == TKind::Ident {
                            out.push(vs);
                        } else if depth < 8
                            && matches!(toks[vs].kind, TKind::LBrace | TKind::LBrack)
                            && let Some(cb) = lex.close_of(vs)
                            && cb <= seg_e
                        {
                            collect_ts_binding_names(
                                lex,
                                vs,
                                cb,
                                toks[vs].kind == TKind::LBrace,
                                depth + 1,
                                out,
                            );
                        }
                    }
                } else if toks[seg_s].kind == TKind::Ident {
                    out.push(seg_s);
                }
            } else if toks[seg_s].kind == TKind::Ident {
                out.push(seg_s);
            } else if depth < 8
                && matches!(toks[seg_s].kind, TKind::LBrace | TKind::LBrack)
                && let Some(cb) = lex.close_of(seg_s)
                && cb <= seg_e
            {
                collect_ts_binding_names(
                    lex,
                    seg_s,
                    cb,
                    toks[seg_s].kind == TKind::LBrace,
                    depth + 1,
                    out,
                );
            }
        }
        seg_s = k + 1;
    }
}

/// Emits `RefKind::TypeRef` on uppercase JSX `<Component ...>` / `<Modal.Header ...>` opening tags.
pub(in crate::scan) fn try_scan_jsx_opening_tag(
    ctx: &mut ExtractCtx<'_>,
    la_idx: usize,
    end: usize,
    enclosing_sym: u32,
    in_test: bool,
) {
    let lex = ctx.lex;
    let src = ctx.src;
    let toks = &lex.toks;
    if la_idx + 1 >= end || toks[la_idx + 1].kind != TKind::Ident {
        return;
    }
    let comp = toks[la_idx + 1].slice(src);
    if !comp.first().is_some_and(|b| b.is_ascii_uppercase()) {
        return;
    }
    let prev = (la_idx > 0).then(|| toks[la_idx - 1]);
    if prev.is_some_and(|pt| {
        matches!(pt.kind, TKind::Colon2 | TKind::Dot)
            || (pt.kind == TKind::Ident
                && matches!(
                    pt.slice(src),
                    b"function" | b"class" | b"interface" | b"type" | b"new"
                ))
    }) {
        return;
    }
    let prev_glued_ident = prev.is_some_and(|pt| {
        pt.kind == TKind::Ident
            && !matches!(
                pt.slice(src),
                b"return" | b"yield" | b"await" | b"throw" | b"case" | b"else" | b"do" | b"default"
            )
            && pt.off + (pt.len as u32) == toks[la_idx].off
    });
    let mut q = la_idx + 2;
    let mut sub_comp: Option<(usize, &[u8])> = None;
    while q + 1 < end && toks[q].kind == TKind::Dot && toks[q + 1].kind == TKind::Ident {
        sub_comp = Some((q + 1, toks[q + 1].slice(src)));
        q += 2;
    }
    if !prev_glued_ident && q < end && toks[q].kind == TKind::LAngle {
        let ga = skip_angles(toks, q, (q + 64).min(end));
        if ga > q && toks[ga - 1].kind == TKind::RAngle {
            q = ga;
        }
    }
    let is_self_close = q + 1 < end
        && toks[q].kind == TKind::Other
        && toks[q].slice(src) == b"/"
        && toks[q + 1].kind == TKind::RAngle;
    let is_jsx = if is_self_close {
        true
    } else if prev_glued_ident {
        false
    } else if q < end && toks[q].kind == TKind::RAngle {
        let is_gen_arrow = if q + 1 < end
            && toks[q + 1].kind == TKind::LParen
            && let Some(cp) = lex.close_of(q + 1)
        {
            let close_ln = ctx.line(toks[cp].off);
            let fa = skip_ts_return_type(lex, src, toks, cp + 1, close_ln + 4, ctx.line_offs);
            fa < end && toks[fa].kind == TKind::Arrow && (toks[fa].flags & TOK_FLAG_FAT_ARROW) != 0
        } else {
            false
        };
        !is_gen_arrow
    } else if q < end
        && ((toks[q].kind == TKind::Ident
            && !matches!(
                toks[q].slice(src),
                b"extends" | b"in" | b"of" | b"instanceof" | b"as" | b"satisfies" | b"is"
            ))
            || toks[q].kind == TKind::LBrace)
    {
        let mut pk = q;
        let pk_lim = (q + 128).min(end);
        let mut found_close = false;
        while pk < pk_lim {
            match toks[pk].kind {
                TKind::RAngle => {
                    found_close = true;
                    break;
                }
                TKind::LParen | TKind::LBrace | TKind::LBrack => {
                    if let Some(cb) = lex.close_of(pk) {
                        pk = cb + 1;
                        continue;
                    }
                    break;
                }
                TKind::Semi | TKind::RBrace => break,
                _ => pk += 1,
            }
        }
        found_close
    } else {
        false
    };
    if is_jsx {
        let ln = ctx.line(toks[la_idx + 1].off);
        ctx.emit_ref(comp, b"", enclosing_sym, ln, RefKind::TypeRef, in_test);
        if let Some((si, sname)) = sub_comp
            && sname.first().is_some_and(|b| b.is_ascii_uppercase())
        {
            let sln = ctx.line(toks[si].off);
            ctx.emit_ref(sname, comp, enclosing_sym, sln, RefKind::TypeRef, in_test);
        }
    }
}

// ==================== TYPESCRIPT / TSX / JAVASCRIPT ====================
pub(in crate::scan) fn extract_ts_js(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut scopes = ScopeStack::new();
    let mut meta = PendingMeta::default();
    let mut locals = LocalSet::new();
    let mut destruct_names: Vec<usize> = Vec::new();
    let mut i = 0usize;

    while i < n {
        while scopes.last().is_some_and(|s| i >= s.close_tok) {
            scopes.pop();
        }
        let cur_scope = scopes.last().map(|s| s.name).unwrap_or_default();
        let cur_class =
            scopes.iter().rev().find(|s| s.is_type_body).map(|s| s.name).unwrap_or_default();
        let t = toks[i];

        match t.kind {
            TKind::Doc => {
                let ln = ctx.line(t.off);
                meta.note_doc(t, ln);
                i += 1;
            }
            TKind::At => {
                let ln = ctx.line(t.off);
                meta.note_attr(ln);
                let next_p = parse_ts_decorator(ctx.lex, ctx.src, i, &mut meta, ctx.out);
                i = next_p.max(i + 1);
            }
            TKind::LBrace if cur_class.len == 0 => {
                meta.clear();
                if let Some(cb) = ctx.lex.close_of(i) {
                    locals.clear();
                    scan_body_calls(ctx, u32::MAX, i, cb, ctx.out.is_test_file, &mut locals);
                    i = cb + 1;
                } else {
                    i += 1;
                }
            }
            TKind::LParen if cur_class.len == 0 => {
                meta.clear();
                if let Some(cp) = ctx.lex.close_of(i) {
                    locals.clear();
                    scan_body_calls(ctx, u32::MAX, i, cp + 1, ctx.out.is_test_file, &mut locals);
                    i = cp + 1;
                } else {
                    i += 1;
                }
            }
            TKind::Ident | TKind::Hash if cur_class.len > 0 || t.kind == TKind::Ident => {
                let sig_start = t.off;
                let mut p = i;
                let mut is_exported = false;
                let mut saw_default = false;
                let mut is_async = false;

                loop {
                    if p >= n || toks[p].kind != TKind::Ident {
                        break;
                    }
                    match toks[p].slice(ctx.src) {
                        b"export" => {
                            is_exported = true;
                            p += 1;
                        }
                        b"default" if is_exported => {
                            saw_default = true;
                            p += 1;
                        }
                        b"declare" | b"abstract" | b"public" | b"protected" | b"private"
                        | b"static" | b"readonly" | b"override" => p += 1,
                        b"async" => {
                            is_async = true;
                            p += 1;
                        }
                        _ => break,
                    }
                }

                if ((cur_class.len > 0 && p > i) || (is_exported && saw_default))
                    && p < n
                    && toks[p].kind == TKind::LBrace
                {
                    let cb = ctx.lex.close_of(p).unwrap_or(p);
                    locals.clear();
                    scan_body_calls(ctx, u32::MAX, p, cb, ctx.out.is_test_file, &mut locals);
                    meta.clear();
                    i = cb + 1;
                    continue;
                }

                if is_exported
                    && !saw_default
                    && p < n
                    && matches!(toks[p].kind, TKind::Star | TKind::LBrace)
                {
                    let decl_ln = ctx.line(t.off);
                    parse_ts_import_or_reexport(ctx, p, true, decl_ln, &mut i);
                    meta.clear();
                    continue;
                }

                if is_exported && saw_default && p < n && toks[p].kind == TKind::LAngle {
                    let decl_ln = ctx.line(toks[p].off);
                    let ee = skip_ts_asi_expr(ctx, p, decl_ln, true);
                    locals.clear();
                    scan_stmt_calls(ctx, u32::MAX, p, ee, ctx.out.is_test_file, &mut locals);
                    meta.clear();
                    i = if ee < n && toks[ee].kind == TKind::Semi { ee + 1 } else { ee.max(p + 1) };
                    continue;
                }

                let is_hash_priv = cur_class.len > 0
                    && p + 1 < n
                    && toks[p].kind == TKind::Hash
                    && toks[p + 1].kind == TKind::Ident
                    && toks[p].off + 1 == toks[p + 1].off;

                if p >= n || (toks[p].kind != TKind::Ident && !is_hash_priv) {
                    meta.clear();
                    i = p.max(i + 1);
                    continue;
                }

                if toks[p].kind == TKind::Ident
                    && toks[p].slice(ctx.src) == b"const"
                    && p + 1 < n
                    && toks[p + 1].kind == TKind::Ident
                    && toks[p + 1].slice(ctx.src) == b"enum"
                {
                    p += 1;
                }

                let kw = toks[p].slice(ctx.src);
                let decl_ln = ctx.line(toks[p].off);
                let attr_ln = meta.attr_or(decl_ln);
                let mut flags = if is_exported || (cur_class.len > 0 && !is_hash_priv) {
                    SYM_FLAG_EXPORTED
                } else {
                    0
                };
                if is_async {
                    flags |= SYM_FLAG_ASYNC;
                }

                match kw {
                    b"import"
                        if p + 1 < n && !matches!(toks[p + 1].kind, TKind::Dot | TKind::LParen) =>
                    {
                        parse_ts_import_or_reexport(ctx, p + 1, false, decl_ln, &mut i);
                        meta.clear();
                    }
                    b"type"
                        if is_exported
                            && p + 1 < n
                            && matches!(toks[p + 1].kind, TKind::LBrace | TKind::Star) =>
                    {
                        parse_ts_import_or_reexport(ctx, p + 1, true, decl_ln, &mut i);
                        meta.clear();
                    }
                    b"function" => {
                        let mut q = p + 1;
                        if q < n && toks[q].kind == TKind::Star {
                            q += 1;
                        }
                        if q < n && toks[q].kind == TKind::Ident {
                            let fname = toks[q].slice(ctx.src);
                            let (r, params) = scan_ts_fn_header(ctx, q + 1, decl_ln, false);
                            let sig_end =
                                toks[(r - 1).max(q)].off + toks[(r - 1).max(q)].len as u32;
                            i = ctx
                                .emit_callable(
                                    fname,
                                    cur_scope,
                                    sig_start,
                                    sig_end,
                                    &mut meta,
                                    SymKind::Function,
                                    flags,
                                    attr_ln,
                                    decl_ln,
                                    decl_ln,
                                    r,
                                    params,
                                    false,
                                    &mut locals,
                                )
                                .max(q + 1)
                                .min(n);
                        } else {
                            let (r, params) = scan_ts_fn_header(ctx, q, decl_ln, true);
                            if r < n
                                && toks[r].kind == TKind::LBrace
                                && let Some(cb) = ctx.lex.close_of(r)
                            {
                                locals.clear();
                                if let Some((op, cp)) = params {
                                    collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                                }
                                scan_body_calls(
                                    ctx,
                                    u32::MAX,
                                    r,
                                    cb,
                                    ctx.out.is_test_file,
                                    &mut locals,
                                );
                                i = cb + 1;
                            } else {
                                i = r.max(q + 1).min(n);
                            }
                            meta.clear();
                        }
                    }
                    b"class" | b"interface" | b"enum" | b"namespace"
                        if p + 1 < n && toks[p + 1].kind == TKind::Ident =>
                    {
                        let cname = toks[p + 1].slice(ctx.src);
                        let kind = match kw {
                            b"class" => SymKind::Class,
                            b"interface" => SymKind::Interface,
                            b"enum" => SymKind::Enum,
                            _ => SymKind::Module,
                        };
                        let q = scan_heritage_to_lbrace(ctx, p + 2, n, cname, decl_ln);
                        let sig_end =
                            toks[(q - 1).max(p + 1)].off + toks[(q - 1).max(p + 1)].len as u32;
                        if q < n && toks[q].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(q).unwrap_or(q);
                            let end_ln = ctx.line(toks[cb].off);
                            let sp = ctx.out.push_bytes(cname);
                            let ty_sym_id = ctx.emit_sym(
                                cname, cur_scope, sig_start, sig_end, meta.doc, meta.route, kind,
                                flags, attr_ln, decl_ln, end_ln, false,
                            );
                            if matches!(kind, SymKind::Class | SymKind::Module) {
                                scopes.push(ScopeFrame {
                                    close_tok: cb,
                                    name: sp,
                                    is_test_mod: false,
                                    is_type_body: kind == SymKind::Class,
                                    members_exported: false,
                                });
                                i = q + 1;
                            } else {
                                if kind == SymKind::Enum {
                                    emit_brace_enum_variants(
                                        ctx,
                                        sp,
                                        q,
                                        cb,
                                        false,
                                        SYM_FLAG_EXPORTED,
                                        false,
                                    );
                                } else if kind == SymKind::Interface {
                                    ctx.emit_pascal_type_refs(
                                        q + 1,
                                        cb,
                                        ty_sym_id,
                                        cname,
                                        false,
                                        false,
                                    );
                                }
                                i = cb + 1;
                            }
                        } else {
                            i = (q + 1).min(n);
                        }
                        meta.clear();
                    }
                    b"type" if p + 1 < n && toks[p + 1].kind == TKind::Ident => {
                        let tname = toks[p + 1].slice(ctx.src);
                        let mut q = p + 2;
                        let mut eq_pos = None;
                        while q < n && !matches!(toks[q].kind, TKind::Semi | TKind::RBrace) {
                            if toks[q].kind == TKind::Eq && eq_pos.is_none() {
                                eq_pos = Some(q);
                            }
                            if matches!(toks[q].kind, TKind::LBrace | TKind::LParen | TKind::LBrack)
                                && let Some(cb) = ctx.lex.close_of(q)
                            {
                                q = cb + 1;
                                if eq_pos.is_some() {
                                    break;
                                }
                                continue;
                            }
                            if eq_pos.is_some() && ctx.line(toks[q].off) > decl_ln {
                                break;
                            }
                            q += 1;
                        }
                        let end_tok = if q < n && toks[q].kind == TKind::Semi {
                            q
                        } else {
                            q.saturating_sub(1).max(p + 1)
                        };
                        let end_ln = ctx.line(toks[end_tok].off);
                        let sig_last = eq_pos.map(|e| e - 1).unwrap_or(p + 1);
                        let sig_end = toks[sig_last].off + toks[sig_last].len as u32;
                        let alias_sym_id = ctx.emit_sym(
                            tname,
                            cur_scope,
                            sig_start,
                            sig_end,
                            meta.doc,
                            Span32::default(),
                            SymKind::TypeAlias,
                            flags,
                            attr_ln,
                            decl_ln,
                            end_ln,
                            false,
                        );
                        if let Some(eq_i) = eq_pos {
                            ctx.emit_pascal_type_refs(
                                eq_i + 1,
                                (end_tok + 1).min(n),
                                alias_sym_id,
                                tname,
                                false,
                                false,
                            );
                        }
                        meta.clear();
                        i = if q < n && toks[q].kind == TKind::Semi { q + 1 } else { q.max(p + 2) };
                    }
                    b"const" | b"let" | b"var"
                        if p + 1 < n
                            && matches!(
                                toks[p + 1].kind,
                                TKind::Ident | TKind::LBrace | TKind::LBrack
                            ) =>
                    {
                        let mut d = p + 1;
                        let mut first_decl = true;
                        loop {
                            let d_ln = ctx.line(toks[d].off);
                            let d_sig_start = if first_decl { sig_start } else { toks[d].off };
                            let d_attr_ln = if first_decl { attr_ln } else { d_ln };
                            let d_doc = if first_decl { meta.doc } else { Span32::default() };

                            if toks[d].kind == TKind::Ident {
                                let vname = toks[d].slice(ctx.src);
                                let mut q = d + 1;
                                let q_lim = (d + 1 + 256).min(n);
                                while q < q_lim
                                    && !matches!(
                                        toks[q].kind,
                                        TKind::Eq | TKind::Semi | TKind::Comma | TKind::RBrace
                                    )
                                {
                                    if matches!(
                                        toks[q].kind,
                                        TKind::LParen | TKind::LBrace | TKind::LBrack
                                    ) && let Some(cb) = ctx.lex.close_of(q)
                                    {
                                        q = cb + 1;
                                        continue;
                                    }
                                    if toks[q].kind == TKind::LAngle {
                                        let ga = skip_angles(toks, q, q_lim);
                                        if ga > q && toks[ga - 1].kind == TKind::RAngle {
                                            q = ga;
                                            continue;
                                        }
                                    }
                                    if ctx.line(toks[q].off) > d_ln + 2 {
                                        break;
                                    }
                                    q += 1;
                                }
                                if q < n
                                    && toks[q].kind == TKind::Eq
                                    && let Some((rhs_async, param_span, fa)) =
                                        detect_ts_arrow_fn(ctx, q + 1)
                                {
                                    let d_flags =
                                        flags | if rhs_async { SYM_FLAG_ASYNC } else { 0 };
                                    let sig_end = toks[fa - 1].off + toks[fa - 1].len as u32;
                                    let body_start = fa + 1;
                                    let next_after = if body_start < n
                                        && toks[body_start].kind == TKind::LBrace
                                    {
                                        ctx.emit_callable(
                                            vname,
                                            cur_scope,
                                            d_sig_start,
                                            sig_end,
                                            &mut meta,
                                            SymKind::Function,
                                            d_flags,
                                            d_attr_ln,
                                            d_ln,
                                            d_ln,
                                            body_start,
                                            Some(param_span),
                                            false,
                                            &mut locals,
                                        )
                                    } else {
                                        let ee =
                                            skip_ts_asi_expr_ex(ctx, body_start, d_ln, true, true);
                                        let last_t = ee.saturating_sub(1).max(fa);
                                        let end_ln = ctx.line(
                                            toks[last_t].off
                                                + toks[last_t].len.saturating_sub(1) as u32,
                                        );
                                        let sym_id = ctx.emit_sym(
                                            vname,
                                            cur_scope,
                                            d_sig_start,
                                            sig_end,
                                            d_doc,
                                            if first_decl { meta.route } else { Span32::default() },
                                            SymKind::Function,
                                            d_flags,
                                            d_attr_ln,
                                            d_ln,
                                            end_ln,
                                            false,
                                        );
                                        ctx.emit_pascal_type_refs(
                                            d + 1,
                                            fa,
                                            sym_id,
                                            vname,
                                            false,
                                            false,
                                        );
                                        locals.clear();
                                        collect_param_locals(
                                            ctx.src,
                                            toks,
                                            param_span.0,
                                            param_span.1,
                                            &mut locals,
                                        );
                                        scan_body_calls(ctx, sym_id, fa, ee, false, &mut locals);
                                        meta.clear();
                                        ee.max(body_start)
                                    };
                                    if next_after + 1 < n
                                        && toks[next_after].kind == TKind::Comma
                                        && matches!(
                                            toks[next_after + 1].kind,
                                            TKind::Ident | TKind::LBrace | TKind::LBrack
                                        )
                                    {
                                        d = next_after + 1;
                                        first_decl = false;
                                        meta.clear();
                                        continue;
                                    }
                                    i = if next_after < n && toks[next_after].kind == TKind::Semi {
                                        next_after + 1
                                    } else {
                                        next_after.max(d + 1)
                                    };
                                    break;
                                }

                                let has_eq = q < n && toks[q].kind == TKind::Eq;
                                let init_end = if has_eq {
                                    skip_ts_asi_expr_ex(ctx, q + 1, d_ln, true, true)
                                } else {
                                    skip_ts_asi_expr_ex(ctx, d + 1, d_ln, false, true)
                                };
                                let end_ln = if init_end > d {
                                    let lt = (init_end - 1).min(n - 1);
                                    ctx.line(toks[lt].off + toks[lt].len.saturating_sub(1) as u32)
                                        .max(d_ln)
                                } else {
                                    d_ln
                                };
                                let const_sym_id =
                                    if cur_class.len == 0 && (is_exported || kw == b"const") {
                                        let sig_end = toks[d].off + toks[d].len as u32;
                                        ctx.emit_sym(
                                            vname,
                                            cur_scope,
                                            d_sig_start,
                                            sig_end,
                                            d_doc,
                                            Span32::default(),
                                            SymKind::Constant,
                                            flags,
                                            d_attr_ln,
                                            d_ln,
                                            end_ln,
                                            false,
                                        )
                                    } else {
                                        u32::MAX
                                    };
                                if has_eq && init_end > q {
                                    if cur_class.len == 0
                                        && q + 3 < init_end
                                        && toks[q + 1].kind == TKind::Ident
                                        && toks[q + 1].slice(ctx.src) == b"require"
                                        && toks[q + 2].kind == TKind::LParen
                                        && toks[q + 3].kind == TKind::Str
                                    {
                                        let ms = ctx
                                            .out
                                            .push_bytes(strip_quotes(toks[q + 3].slice(ctx.src)));
                                        ctx.out
                                            .imports
                                            .push(ExtractedImport::new(ms, Span32::default()));
                                    }
                                    locals.clear();
                                    scan_body_calls(
                                        ctx,
                                        const_sym_id,
                                        q,
                                        init_end,
                                        false,
                                        &mut locals,
                                    );
                                }
                                meta.clear();
                                if init_end + 1 < n
                                    && toks[init_end].kind == TKind::Comma
                                    && matches!(
                                        toks[init_end + 1].kind,
                                        TKind::Ident | TKind::LBrace | TKind::LBrack
                                    )
                                {
                                    d = init_end + 1;
                                    first_decl = false;
                                    continue;
                                }
                                i = if init_end < n && toks[init_end].kind == TKind::Semi {
                                    init_end + 1
                                } else {
                                    init_end.max(d + 1)
                                };
                                break;
                            } else if let Some(pat_cb) = ctx.lex.close_of(d) {
                                destruct_names.clear();
                                collect_ts_binding_names(
                                    ctx.lex,
                                    d,
                                    pat_cb,
                                    toks[d].kind == TKind::LBrace,
                                    0,
                                    &mut destruct_names,
                                );
                                let pat_end_ln = ctx.line(toks[pat_cb].off);
                                let mut q = pat_cb + 1;
                                let q_lim = (pat_cb + 1 + 256).min(n);
                                while q < q_lim
                                    && !matches!(
                                        toks[q].kind,
                                        TKind::Eq | TKind::Semi | TKind::Comma | TKind::RBrace
                                    )
                                {
                                    if matches!(
                                        toks[q].kind,
                                        TKind::LParen | TKind::LBrace | TKind::LBrack
                                    ) && let Some(cb) = ctx.lex.close_of(q)
                                    {
                                        q = cb + 1;
                                        continue;
                                    }
                                    if ctx.line(toks[q].off) > pat_end_ln + 2 {
                                        break;
                                    }
                                    q += 1;
                                }
                                let has_eq = q < n && toks[q].kind == TKind::Eq;
                                let init_end = if has_eq {
                                    skip_ts_asi_expr_ex(ctx, q + 1, pat_end_ln, true, true)
                                } else {
                                    q
                                };
                                let end_ln = if init_end > d {
                                    let lt = (init_end - 1).min(n - 1);
                                    ctx.line(toks[lt].off + toks[lt].len.saturating_sub(1) as u32)
                                        .max(d_ln)
                                } else {
                                    pat_end_ln.max(d_ln)
                                };
                                let mut first_sym_id = u32::MAX;
                                if cur_class.len == 0 && (is_exported || kw == b"const") {
                                    let pat_sig_end = toks[pat_cb].off + toks[pat_cb].len as u32;
                                    for &bi in &destruct_names {
                                        let bname = toks[bi].slice(ctx.src);
                                        let b_ln = ctx.line(toks[bi].off);
                                        let id = ctx.emit_sym(
                                            bname,
                                            cur_scope,
                                            d_sig_start,
                                            pat_sig_end,
                                            d_doc,
                                            Span32::default(),
                                            SymKind::Constant,
                                            flags,
                                            d_attr_ln,
                                            b_ln,
                                            end_ln,
                                            false,
                                        );
                                        if first_sym_id == u32::MAX {
                                            first_sym_id = id;
                                        }
                                    }
                                }
                                locals.clear();
                                scan_body_calls(ctx, first_sym_id, d, pat_cb, false, &mut locals);
                                if has_eq && init_end > q {
                                    if cur_class.len == 0
                                        && q + 3 < init_end
                                        && toks[q + 1].kind == TKind::Ident
                                        && toks[q + 1].slice(ctx.src) == b"require"
                                        && toks[q + 2].kind == TKind::LParen
                                        && toks[q + 3].kind == TKind::Str
                                    {
                                        let ms = ctx
                                            .out
                                            .push_bytes(strip_quotes(toks[q + 3].slice(ctx.src)));
                                        if destruct_names.is_empty() {
                                            ctx.out
                                                .imports
                                                .push(ExtractedImport::new(ms, Span32::default()));
                                        } else {
                                            for &bi in &destruct_names {
                                                let im =
                                                    ctx.out.push_bytes(toks[bi].slice(ctx.src));
                                                ctx.out.imports.push(ExtractedImport::new(ms, im));
                                            }
                                        }
                                    }
                                    scan_body_calls(
                                        ctx,
                                        first_sym_id,
                                        q,
                                        init_end,
                                        false,
                                        &mut locals,
                                    );
                                }
                                meta.clear();
                                if init_end + 1 < n
                                    && toks[init_end].kind == TKind::Comma
                                    && matches!(
                                        toks[init_end + 1].kind,
                                        TKind::Ident | TKind::LBrace | TKind::LBrack
                                    )
                                {
                                    d = init_end + 1;
                                    first_decl = false;
                                    continue;
                                }
                                i = if init_end < n && toks[init_end].kind == TKind::Semi {
                                    init_end + 1
                                } else {
                                    init_end.max(pat_cb + 1)
                                };
                                break;
                            } else {
                                meta.clear();
                                i = d + 1;
                                break;
                            }
                        }
                    }
                    _ if cur_class.len > 0
                        && (is_hash_priv || !is_non_call_keyword(ctx.lang, kw)) =>
                    {
                        let (m_idx, mname): (usize, &[u8]) = if is_hash_priv {
                            let id_end = toks[p + 1].off as usize + toks[p + 1].len as usize;
                            (p + 1, &ctx.src[toks[p].off as usize..id_end])
                        } else if matches!(kw, b"get" | b"set") && p + 1 < n {
                            if toks[p + 1].kind == TKind::Ident {
                                (p + 1, toks[p + 1].slice(ctx.src))
                            } else if p + 2 < n
                                && toks[p + 1].kind == TKind::Hash
                                && toks[p + 2].kind == TKind::Ident
                                && toks[p + 1].off + 1 == toks[p + 2].off
                            {
                                flags &= !SYM_FLAG_EXPORTED;
                                let id_end = toks[p + 2].off as usize + toks[p + 2].len as usize;
                                (p + 2, &ctx.src[toks[p + 1].off as usize..id_end])
                            } else {
                                (p, toks[p].slice(ctx.src))
                            }
                        } else {
                            (p, toks[p].slice(ctx.src))
                        };
                        let mut q = m_idx + 1;
                        while q < n
                            && (toks[q].kind == TKind::Bang
                                || (toks[q].kind == TKind::Other && toks[q].slice(ctx.src) == b"?"))
                        {
                            q += 1;
                        }
                        q = skip_angles(toks, q, (q + 257).min(n));
                        if q < n
                            && toks[q].kind == TKind::LParen
                            && let Some(cp) = ctx.lex.close_of(q)
                        {
                            let close_ln = ctx.line(toks[cp].off);
                            let r = skip_doc_before_body_or_semi(
                                toks,
                                skip_ts_return_type(
                                    ctx.lex,
                                    ctx.src,
                                    toks,
                                    cp + 1,
                                    close_ln + 12,
                                    ctx.line_offs,
                                ),
                            );
                            let is_asi_proto =
                                r >= n
                                    || toks[r].kind == TKind::RBrace
                                    || (!matches!(toks[r].kind, TKind::Dot | TKind::LParen)
                                        && ctx.src[(toks[r - 1].off as usize
                                            + toks[r - 1].len as usize)
                                            .min(toks[r].off as usize)
                                            ..toks[r].off as usize]
                                            .contains(&b'\n'));
                            if (r < n && matches!(toks[r].kind, TKind::LBrace | TKind::Semi))
                                || is_asi_proto
                            {
                                let mkind = if mname == b"constructor" {
                                    SymKind::Constructor
                                } else {
                                    SymKind::Method
                                };
                                let sig_end =
                                    toks[(r - 1).max(cp)].off + toks[(r - 1).max(cp)].len as u32;
                                i = ctx
                                    .emit_callable(
                                        mname,
                                        cur_class,
                                        sig_start,
                                        sig_end,
                                        &mut meta,
                                        mkind,
                                        flags,
                                        attr_ln,
                                        decl_ln,
                                        close_ln,
                                        r,
                                        Some((q, cp)),
                                        false,
                                        &mut locals,
                                    )
                                    .max(cp + 1)
                                    .min(n);
                                continue;
                            }
                        } else if q < n
                            && matches!(toks[q].kind, TKind::Eq | TKind::Colon | TKind::Semi)
                        {
                            let mut eq_idx = q;
                            if toks[eq_idx].kind == TKind::Colon {
                                let eq_lim = (eq_idx + 128).min(n);
                                while eq_idx < eq_lim
                                    && !matches!(
                                        toks[eq_idx].kind,
                                        TKind::Eq | TKind::Semi | TKind::RBrace
                                    )
                                {
                                    if matches!(
                                        toks[eq_idx].kind,
                                        TKind::LParen | TKind::LBrace | TKind::LBrack
                                    ) && let Some(cb) = ctx.lex.close_of(eq_idx)
                                    {
                                        eq_idx = cb + 1;
                                        continue;
                                    }
                                    if toks[eq_idx].kind == TKind::LAngle {
                                        let ga = skip_angles(toks, eq_idx, eq_lim);
                                        if ga > eq_idx && toks[ga - 1].kind == TKind::RAngle {
                                            eq_idx = ga;
                                            continue;
                                        }
                                    }
                                    if eq_idx > q && ctx.line(toks[eq_idx].off) > decl_ln + 2 {
                                        break;
                                    }
                                    eq_idx += 1;
                                }
                            }
                            if eq_idx < n
                                && toks[eq_idx].kind == TKind::Eq
                                && let Some((rhs_async, param_span, fa)) =
                                    detect_ts_arrow_fn(ctx, eq_idx + 1)
                            {
                                let m_flags = flags | if rhs_async { SYM_FLAG_ASYNC } else { 0 };
                                let sig_end = toks[fa - 1].off + toks[fa - 1].len as u32;
                                let body_start = fa + 1;
                                if body_start < n && toks[body_start].kind == TKind::LBrace {
                                    let next_after = ctx.emit_callable(
                                        mname,
                                        cur_class,
                                        sig_start,
                                        sig_end,
                                        &mut meta,
                                        SymKind::Method,
                                        m_flags,
                                        attr_ln,
                                        decl_ln,
                                        decl_ln,
                                        body_start,
                                        Some(param_span),
                                        false,
                                        &mut locals,
                                    );
                                    i = if next_after < n && toks[next_after].kind == TKind::Semi {
                                        next_after + 1
                                    } else {
                                        next_after.max(p + 1).min(n)
                                    };
                                } else {
                                    let ee = skip_ts_asi_expr(ctx, body_start, decl_ln, true);
                                    let last_t = ee.saturating_sub(1).max(fa);
                                    let end_ln = ctx.line(
                                        toks[last_t].off
                                            + toks[last_t].len.saturating_sub(1) as u32,
                                    );
                                    let sym_id = ctx.emit_sym(
                                        mname,
                                        cur_class,
                                        sig_start,
                                        sig_end,
                                        meta.doc,
                                        meta.route,
                                        SymKind::Method,
                                        m_flags,
                                        attr_ln,
                                        decl_ln,
                                        end_ln,
                                        false,
                                    );
                                    locals.clear();
                                    collect_param_locals(
                                        ctx.src,
                                        toks,
                                        param_span.0,
                                        param_span.1,
                                        &mut locals,
                                    );
                                    scan_body_calls(ctx, sym_id, fa, ee, false, &mut locals);
                                    meta.clear();
                                    i = if ee < n && toks[ee].kind == TKind::Semi {
                                        ee + 1
                                    } else {
                                        ee.max(body_start)
                                    };
                                }
                                continue;
                            }
                            let mut fe = q;
                            while fe < n && !matches!(toks[fe].kind, TKind::Semi | TKind::RBrace) {
                                if matches!(
                                    toks[fe].kind,
                                    TKind::LParen | TKind::LBrace | TKind::LBrack
                                ) && let Some(cb) = ctx.lex.close_of(fe)
                                {
                                    fe = cb + 1;
                                    continue;
                                }
                                if fe > q
                                    && ctx.line(toks[fe].off) > ctx.line(toks[fe - 1].off)
                                    && !matches!(
                                        toks[fe - 1].kind,
                                        TKind::Eq | TKind::Colon | TKind::Other | TKind::Dot
                                    )
                                    && !matches!(
                                        toks[fe].kind,
                                        TKind::Eq | TKind::Dot | TKind::Other | TKind::Colon
                                    )
                                {
                                    break;
                                }
                                fe += 1;
                            }
                            locals.clear();
                            scan_body_calls(ctx, u32::MAX, q, fe, false, &mut locals);
                            meta.clear();
                            i = if fe < n && toks[fe].kind == TKind::Semi {
                                fe + 1
                            } else {
                                fe.max(p + 1)
                            };
                            continue;
                        }
                        meta.clear();
                        i = p + 1;
                    }
                    _ => {
                        if cur_class.len == 0
                            && p + 3 < n
                            && toks[p + 1].kind == TKind::Dot
                            && toks[p + 2].kind == TKind::Ident
                            && toks[p + 3].kind == TKind::LParen
                        {
                            let verb = toks[p + 2].slice(ctx.src);
                            if matches!(verb, b"get" | b"post" | b"put" | b"delete" | b"patch")
                                && p + 4 < n
                                && toks[p + 4].kind == TKind::Str
                            {
                                let path_b = strip_quotes(toks[p + 4].slice(ctx.src));
                                if path_b.starts_with(b"/")
                                    && let Some(cp) = ctx.lex.close_of(p + 3)
                                {
                                    let r_sp = push_http_route(verb, path_b, ctx.out);
                                    let mut rname = [0u8; 96];
                                    let rb = ctx.out.bytes_at(r_sp);
                                    let rlen = rb.len().min(rname.len());
                                    rname[..rlen].copy_from_slice(&rb[..rlen]);
                                    for ht in &toks[p + 5..cp] {
                                        if ht.kind == TKind::Ident {
                                            ctx.emit_ref(
                                                ht.slice(ctx.src),
                                                b"",
                                                u32::MAX,
                                                decl_ln,
                                                RefKind::Call,
                                                false,
                                            );
                                        }
                                    }
                                    let route_end_ln = ctx.line(toks[cp].off);
                                    ctx.emit_sym(
                                        &rname[..rlen],
                                        Span32::default(),
                                        toks[p].off,
                                        toks[p + 4].off + toks[p + 4].len as u32,
                                        Span32::default(),
                                        r_sp,
                                        SymKind::Endpoint,
                                        SYM_FLAG_EXPORTED,
                                        decl_ln,
                                        decl_ln,
                                        route_end_ln,
                                        false,
                                    );
                                    meta.clear();
                                    i = cp + 1;
                                    continue;
                                }
                            }
                        }
                        if cur_class.len == 0 && !is_non_call_keyword(ctx.lang, kw) {
                            let mut ce = p + 1;
                            while ce + 1 < n
                                && toks[ce].kind == TKind::Dot
                                && toks[ce + 1].kind == TKind::Ident
                            {
                                ce += 2;
                            }
                            if ce < n
                                && toks[ce].kind == TKind::LParen
                                && let Some(cp) = ctx.lex.close_of(ce)
                            {
                                locals.clear();
                                scan_stmt_calls(
                                    ctx,
                                    u32::MAX,
                                    p,
                                    cp + 1,
                                    ctx.out.is_test_file,
                                    &mut locals,
                                );
                                meta.clear();
                                i = cp + 1;
                                continue;
                            }
                            meta.clear();
                            i = ce;
                            continue;
                        }
                        meta.clear();
                        i = p + 1;
                    }
                }
            }
            _ => {
                meta.clear();
                i += 1;
            }
        }
    }
}

fn parse_ts_import_or_reexport(
    ctx: &mut ExtractCtx<'_>,
    start: usize,
    is_reexport: bool,
    line: u32,
    next_i: &mut usize,
) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut p = start;
    if p < n && toks[p].kind == TKind::Ident && toks[p].slice(ctx.src) == b"type" {
        p += 1;
    }
    if !is_reexport && p < n && toks[p].kind == TKind::Str {
        let ms = ctx.out.push_bytes(strip_quotes(toks[p].slice(ctx.src)));
        ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
        p += 1;
        if p < n && toks[p].kind == TKind::Semi {
            p += 1;
        }
        *next_i = p;
        return;
    }
    if p + 4 < n
        && toks[p].kind == TKind::Ident
        && toks[p + 1].kind == TKind::Eq
        && toks[p + 2].kind == TKind::Ident
        && toks[p + 2].slice(ctx.src) == b"require"
        && toks[p + 3].kind == TKind::LParen
        && toks[p + 4].kind == TKind::Str
    {
        let ms = ctx.out.push_bytes(strip_quotes(toks[p + 4].slice(ctx.src)));
        ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
        let mut end_p = ctx.lex.close_of(p + 3).map_or(p + 5, |cp| cp + 1);
        if end_p < n && toks[end_p].kind == TKind::Semi {
            end_p += 1;
        }
        *next_i = end_p;
        return;
    }

    let mut named: Vec<(&[u8], &[u8])> = Vec::new();
    let mut saw_star_no_alias = false;
    while p < n && toks[p].kind != TKind::Semi {
        if toks[p].kind == TKind::Ident && toks[p].slice(ctx.src) == b"from" {
            p += 1;
            break;
        }
        if toks[p].kind == TKind::Star {
            if p + 2 < n
                && toks[p + 1].kind == TKind::Ident
                && toks[p + 1].slice(ctx.src) == b"as"
                && toks[p + 2].kind == TKind::Ident
            {
                named.push((b"*", toks[p + 2].slice(ctx.src)));
                p += 3;
                continue;
            }
            saw_star_no_alias = true;
            p += 1;
            continue;
        }
        if toks[p].kind == TKind::LBrace
            && let Some(cb) = ctx.lex.close_of(p)
        {
            let mut k = p + 1;
            while k < cb {
                if toks[k].kind == TKind::Ident {
                    let mut s = toks[k].slice(ctx.src);
                    if s == b"type" && k + 1 < cb && toks[k + 1].kind == TKind::Ident {
                        k += 1;
                        s = toks[k].slice(ctx.src);
                    }
                    let alias = if k + 2 < cb
                        && toks[k + 1].kind == TKind::Ident
                        && toks[k + 1].slice(ctx.src) == b"as"
                        && toks[k + 2].kind == TKind::Ident
                    {
                        let a = toks[k + 2].slice(ctx.src);
                        k += 2;
                        a
                    } else {
                        s
                    };
                    named.push((s, alias));
                }
                k += 1;
            }
            p = cb + 1;
            if p < n && toks[p].kind == TKind::Ident && toks[p].slice(ctx.src) == b"from" {
                p += 1;
            }
            break;
        }
        if toks[p].kind == TKind::Ident {
            named.push((b"default", toks[p].slice(ctx.src)));
            p += 1;
            if p < n && toks[p].kind == TKind::Comma {
                p += 1;
                continue;
            }
            if p < n && toks[p].kind == TKind::Ident && toks[p].slice(ctx.src) == b"from" {
                p += 1;
            }
            break;
        }
        if ctx.line(toks[p].off) > line + 20 {
            break;
        }
        p += 1;
    }

    let mod_spec = if p < n && toks[p].kind == TKind::Str {
        let s = strip_quotes(toks[p].slice(ctx.src));
        p += 1;
        s
    } else {
        b""
    };
    let ms = ctx.out.push_bytes(mod_spec);
    if saw_star_no_alias {
        ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
    }
    for (im_b, al_b) in named {
        if !mod_spec.is_empty() {
            let im = ctx.out.push_bytes(im_b);
            ctx.out.imports.push(ExtractedImport::new(ms, im));
        }
        if is_reexport && !al_b.is_empty() {
            let last_t = (p - 1).min(n - 1);
            ctx.emit_reexport(
                al_b,
                im_b,
                toks[start.saturating_sub(1)].off,
                toks[last_t].off + toks[last_t].len as u32,
                line,
            );
        }
    }
    if p < n && toks[p].kind == TKind::Semi {
        p += 1;
    }
    *next_i = p.max(start + 1);
}

// ==================== JAVA EXTRACTOR ====================
pub(in crate::scan) fn extract_java(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut scopes = ScopeStack::new();
    let mut meta = PendingMeta::default();
    let mut locals = LocalSet::new();
    let mut i = 0usize;
    let mut type_syms: Vec<(usize, u32)> = Vec::new();

    while i < n {
        while scopes.last().is_some_and(|s| i >= s.close_tok) {
            scopes.pop();
        }
        while type_syms.last().is_some_and(|&(ct, _)| i >= ct) {
            type_syms.pop();
        }
        let cur_class = scopes.last().map(|s| s.name).unwrap_or_default();
        let cur_type_sym = type_syms.last().map_or(u32::MAX, |&(_, sid)| sid);
        let t = toks[i];

        match t.kind {
            TKind::Doc => {
                let ln = ctx.line(t.off);
                meta.note_doc(t, ln);
                i += 1;
            }
            TKind::At
                if !(i + 2 < n
                    && toks[i + 1].kind == TKind::Ident
                    && toks[i + 1].slice(ctx.src) == b"interface"
                    && toks[i + 2].kind == TKind::Ident) =>
            {
                let ln = ctx.line(t.off);
                meta.note_attr(ln);
                if i + 1 < n
                    && toks[i + 1].kind == TKind::Ident
                    && toks[i + 1].slice(ctx.src) == b"Test"
                {
                    meta.test_fn = true;
                }
                let next_p = parse_ts_decorator(ctx.lex, ctx.src, i, &mut meta, ctx.out);
                i = next_p.max(i + 1);
            }
            TKind::Ident | TKind::At => {
                let sig_start = t.off;
                let s = if t.kind == TKind::Ident { t.slice(ctx.src) } else { b"" };
                if s == b"import" {
                    let semi = skip_to_semi(ctx.lex, i + 1, n);
                    if semi > i + 1 {
                        let start_b = toks[i + 1].off as usize;
                        let end_b = (toks[semi - 1].off + toks[semi - 1].len as u32) as usize;
                        let spec = ctx.src[start_b..end_b].trim_ascii();
                        let spec =
                            spec.strip_prefix(b"static").map(|x| x.trim_ascii()).unwrap_or(spec);
                        let last = spec.rsplit(|&b| b == b'.').next().unwrap_or(spec);
                        let ms = ctx.out.push_bytes(spec);
                        let im = ctx.out.push_bytes(last);
                        ctx.out.imports.push(ExtractedImport::new(ms, im));
                    }
                    meta.clear();
                    i = (semi + 1).min(n);
                    continue;
                }
                if s == b"package" {
                    let semi = skip_to_semi(ctx.lex, i + 1, n);
                    meta.clear();
                    i = (semi + 1).min(n);
                    continue;
                }

                let mut p = i;
                let mut is_private = false;
                let mut saw_static = false;
                let mut saw_final = false;
                while p < n {
                    if toks[p].kind == TKind::At {
                        if p + 2 < n
                            && toks[p + 1].kind == TKind::Ident
                            && toks[p + 1].slice(ctx.src) == b"interface"
                            && toks[p + 2].kind == TKind::Ident
                        {
                            p += 1;
                            break;
                        }
                        p += 1;
                        if p < n && toks[p].kind == TKind::Ident {
                            p += 1;
                            while p + 1 < n
                                && toks[p].kind == TKind::Dot
                                && toks[p + 1].kind == TKind::Ident
                            {
                                p += 2;
                            }
                        }
                        if p < n && toks[p].kind == TKind::LParen {
                            p = ctx.lex.close_of(p).map_or(p + 1, |cp| cp + 1);
                        }
                        continue;
                    }
                    if toks[p].kind != TKind::Ident {
                        break;
                    }
                    match toks[p].slice(ctx.src) {
                        b"private" => {
                            is_private = true;
                            p += 1;
                        }
                        b"static" => {
                            saw_static = true;
                            p += 1;
                        }
                        b"final" => {
                            saw_final = true;
                            p += 1;
                        }
                        b"non"
                            if p + 2 < n
                                && toks[p + 1].kind == TKind::Other
                                && toks[p + 1].slice(ctx.src) == b"-"
                                && toks[p + 2].kind == TKind::Ident
                                && toks[p + 2].slice(ctx.src) == b"sealed" =>
                        {
                            p += 3;
                        }
                        b"public" | b"protected" | b"abstract" | b"synchronized" | b"default"
                        | b"sealed" => p += 1,
                        _ => break,
                    }
                }
                p = skip_angles(toks, p, n);
                if !scopes.is_empty() && p < n && toks[p].kind == TKind::LBrace {
                    if let Some(cb) = ctx.lex.close_of(p) {
                        locals.clear();
                        scan_body_calls(ctx, u32::MAX, p, cb, false, &mut locals);
                        i = cb + 1;
                    } else {
                        i = p + 1;
                    }
                    meta.clear();
                    continue;
                }
                if p >= n || toks[p].kind != TKind::Ident {
                    meta.clear();
                    i = p.max(i + 1);
                    continue;
                }
                let kw = toks[p].slice(ctx.src);
                let decl_ln = ctx.line(toks[p].off);
                let attr_ln = meta.attr_or(decl_ln);
                let flags = if !is_private { SYM_FLAG_EXPORTED } else { 0 };

                if matches!(kw, b"class" | b"interface" | b"enum" | b"record")
                    && p + 1 < n
                    && toks[p + 1].kind == TKind::Ident
                {
                    let cname = toks[p + 1].slice(ctx.src);
                    let kind = match kw {
                        b"interface" => SymKind::Interface,
                        b"enum" => SymKind::Enum,
                        _ => SymKind::Class,
                    };
                    let q = scan_heritage_to_lbrace(ctx, p + 2, (p + 514).min(n), cname, decl_ln);
                    let sig_end =
                        toks[(q - 1).max(p + 1)].off + toks[(q - 1).max(p + 1)].len as u32;
                    if q < n && toks[q].kind == TKind::LBrace {
                        let cb = ctx.lex.close_of(q).unwrap_or(q);
                        let end_ln = ctx.line(toks[cb].off);
                        let sp = ctx.out.push_bytes(cname);
                        let is_test = meta.test_fn;
                        let cls_sym_id = ctx.emit_sym(
                            cname, cur_class, sig_start, sig_end, meta.doc, meta.route, kind,
                            flags, attr_ln, decl_ln, end_ln, is_test,
                        );
                        if kw == b"record" {
                            ctx.emit_pascal_type_refs(p + 2, q, cls_sym_id, cname, false, is_test);
                        }
                        scopes.push(ScopeFrame {
                            close_tok: cb,
                            name: sp,
                            is_test_mod: is_test,
                            is_type_body: true,
                            members_exported: false,
                        });
                        type_syms.push((cb, cls_sym_id));
                        if kind == SymKind::Enum {
                            let ce = skip_to_semi(ctx.lex, q + 1, cb);
                            emit_brace_enum_variants(
                                ctx,
                                sp,
                                q,
                                cb,
                                true,
                                SYM_FLAG_EXPORTED,
                                is_test,
                            );
                            locals.clear();
                            scan_body_calls(ctx, u32::MAX, q, ce, is_test, &mut locals);
                            i = if ce < cb && toks[ce].kind == TKind::Semi { ce + 1 } else { cb };
                        } else {
                            i = q + 1;
                        }
                        meta.clear();
                        continue;
                    }
                }

                if cur_class.len > 0 {
                    let mut q = p;
                    let mut steps = 0usize;
                    let mut paren_at = None;
                    while q < n && steps <= 12 {
                        steps += 1;
                        match toks[q].kind {
                            TKind::LAngle => {
                                let lim = (q + 129).min(n);
                                q = skip_angles(toks, q, lim);
                                if q == lim {
                                    break;
                                }
                            }
                            TKind::LParen if q > p && toks[q - 1].kind == TKind::Ident => {
                                paren_at = Some(q);
                                break;
                            }
                            TKind::Eq | TKind::Semi | TKind::LBrace => break,
                            _ => q += 1,
                        }
                    }
                    if let Some(op) = paren_at
                        && op >= 1
                        && toks[op - 1].kind == TKind::Ident
                        && let Some(cp) = ctx.lex.close_of(op)
                    {
                        let mname = toks[op - 1].slice(ctx.src);
                        if !is_non_call_keyword(ctx.lang, mname) {
                            let mut r = cp + 1;
                            let r_lim = (cp + 1 + 128).min(n);
                            while r < r_lim
                                && !matches!(
                                    toks[r].kind,
                                    TKind::LBrace | TKind::Semi | TKind::RBrace
                                )
                            {
                                r += 1;
                            }
                            if r < n && matches!(toks[r].kind, TKind::LBrace | TKind::Semi) {
                                let sig_end = toks[r - 1].off + toks[r - 1].len as u32;
                                let mkind = if ctx.out.bytes_at(cur_class) == mname {
                                    SymKind::Constructor
                                } else {
                                    SymKind::Method
                                };
                                let in_test = meta.test_fn;
                                i = ctx.emit_callable(
                                    mname,
                                    cur_class,
                                    sig_start,
                                    sig_end,
                                    &mut meta,
                                    mkind,
                                    flags,
                                    attr_ln,
                                    decl_ln,
                                    decl_ln,
                                    r,
                                    Some((op, cp)),
                                    in_test,
                                    &mut locals,
                                );
                                continue;
                            }
                        }
                    } else if q < n && matches!(toks[q].kind, TKind::Eq | TKind::Semi) {
                        let fe = if toks[q].kind == TKind::Semi {
                            q
                        } else {
                            skip_to_semi(ctx.lex, q + 1, n)
                        };
                        let end_ln =
                            if fe < n { ctx.line(toks[fe].off).max(decl_ln) } else { decl_ln };
                        let mut const_sym_id = u32::MAX;
                        if saw_static && saw_final && q > p && toks[q - 1].kind == TKind::Ident {
                            let cname = toks[q - 1].slice(ctx.src);
                            let sig_end = toks[q - 1].off + toks[q - 1].len as u32;
                            const_sym_id = ctx.emit_sym(
                                cname,
                                cur_class,
                                sig_start,
                                sig_end,
                                meta.doc,
                                Span32::default(),
                                SymKind::Constant,
                                flags,
                                attr_ln,
                                decl_ln,
                                end_ln,
                                meta.test_fn,
                            );
                        }
                        let enc_sym =
                            if const_sym_id != u32::MAX { const_sym_id } else { cur_type_sym };
                        let mut cls_tmp = [0u8; 128];
                        let cls_sl = {
                            let cb = ctx.out.bytes_at(cur_class);
                            let l = cb.len().min(cls_tmp.len());
                            cls_tmp[..l].copy_from_slice(&cb[..l]);
                            l
                        };
                        ctx.emit_pascal_type_refs(
                            p,
                            q,
                            enc_sym,
                            &cls_tmp[..cls_sl],
                            false,
                            meta.test_fn,
                        );
                        if toks[q].kind == TKind::Eq {
                            locals.clear();
                            scan_body_calls(ctx, enc_sym, q, fe, meta.test_fn, &mut locals);
                        }
                        meta.clear();
                        i = (fe + 1).min(n);
                        continue;
                    }
                }
                meta.clear();
                i = p + 1;
            }
            _ => {
                if matches!(t.kind, TKind::LBrace | TKind::RBrace | TKind::Semi) {
                    meta.clear();
                }
                i += 1;
            }
        }
    }
}

// ==================== SOLIDITY EXTRACTOR ====================
pub(in crate::scan) fn extract_solidity(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut scopes = ScopeStack::new();
    let mut meta = PendingMeta::default();
    let mut locals = LocalSet::new();
    let mut i = 0usize;
    let mut sol_type_syms: Vec<(usize, u32)> = Vec::new();

    while i < n {
        while scopes.last().is_some_and(|s| i >= s.close_tok) {
            scopes.pop();
        }
        while sol_type_syms.last().is_some_and(|&(ct, _)| i >= ct) {
            sol_type_syms.pop();
        }
        let cur_contract = scopes.last().map(|s| s.name).unwrap_or_default();
        let cur_contract_sym = sol_type_syms.last().map_or(u32::MAX, |&(_, sid)| sid);
        let t = toks[i];
        match t.kind {
            TKind::Doc => {
                let ln = ctx.line(t.off);
                meta.note_doc(t, ln);
                i += 1;
            }
            TKind::Ident => {
                let kw = t.slice(ctx.src);
                let decl_ln = ctx.line(t.off);
                let attr_ln = meta.attr_or(decl_ln);
                match kw {
                    b"import" => {
                        let mut next_p = i + 1;
                        parse_ts_import_or_reexport(ctx, i + 1, false, decl_ln, &mut next_p);
                        i = next_p;
                        meta.clear();
                    }
                    b"contract" | b"library" | b"interface" | b"abstract" => {
                        let mut p = i;
                        if kw == b"abstract"
                            && p + 1 < n
                            && toks[p + 1].slice(ctx.src) == b"contract"
                        {
                            p += 1;
                        }
                        if p + 1 < n && toks[p + 1].kind == TKind::Ident {
                            let cname = toks[p + 1].slice(ctx.src);
                            let kind = if toks[p].slice(ctx.src) == b"interface" {
                                SymKind::Interface
                            } else {
                                SymKind::Contract
                            };
                            let q = scan_heritage_to_lbrace(ctx, p + 2, n, cname, decl_ln);
                            if q < n && toks[q].kind == TKind::LBrace {
                                let cb = ctx.lex.close_of(q).unwrap_or(q);
                                let end_ln = ctx.line(toks[cb].off);
                                let sig_end = toks[q - 1].off + toks[q - 1].len as u32;
                                let sp = ctx.out.push_bytes(cname);
                                let c_sym_id = ctx.emit_sym(
                                    cname,
                                    cur_contract,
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
                                scopes.push(ScopeFrame {
                                    close_tok: cb,
                                    name: sp,
                                    is_test_mod: false,
                                    is_type_body: true,
                                    members_exported: false,
                                });
                                sol_type_syms.push((cb, c_sym_id));
                            }
                            i = (q + 1).min(n);
                        } else {
                            i += 1;
                        }
                        meta.clear();
                    }
                    b"constructor" if cur_contract.len > 0 => {
                        let (q, params) = scan_params_to_body(ctx.lex, i + 1);
                        let sig_end = toks[(q - 1).max(i)].off + toks[(q - 1).max(i)].len as u32;
                        i = ctx
                            .emit_callable(
                                b"constructor",
                                cur_contract,
                                t.off,
                                sig_end,
                                &mut meta,
                                SymKind::Constructor,
                                SYM_FLAG_EXPORTED,
                                attr_ln,
                                decl_ln,
                                decl_ln,
                                q,
                                params,
                                false,
                                &mut locals,
                            )
                            .max(i + 1)
                            .min(n);
                    }
                    b"function" | b"modifier" | b"event" | b"error" | b"struct" | b"enum"
                        if i + 1 < n && toks[i + 1].kind == TKind::Ident =>
                    {
                        let fname = toks[i + 1].slice(ctx.src);
                        let kind = match kw {
                            b"struct" => SymKind::Struct,
                            b"enum" => SymKind::Enum,
                            b"event" => SymKind::Event,
                            b"error" => SymKind::ErrorDef,
                            b"modifier" => SymKind::Modifier,
                            _ if cur_contract.len > 0 => SymKind::Method,
                            _ => SymKind::Function,
                        };
                        let mut q = i + 2;
                        let mut is_priv = false;
                        let mut params = None;
                        while q < n && !matches!(toks[q].kind, TKind::LBrace | TKind::Semi) {
                            if toks[q].kind == TKind::LParen
                                && let Some(cp) = ctx.lex.close_of(q)
                            {
                                if params.is_none() {
                                    params = Some((q, cp));
                                }
                                q = cp + 1;
                                continue;
                            }
                            if toks[q].kind == TKind::Ident
                                && matches!(toks[q].slice(ctx.src), b"private" | b"internal")
                            {
                                is_priv = true;
                            }
                            q += 1;
                        }
                        let sig_end =
                            toks[(q - 1).max(i + 1)].off + toks[(q - 1).max(i + 1)].len as u32;
                        let sol_enum_cb =
                            (kind == SymKind::Enum && q < n && toks[q].kind == TKind::LBrace)
                                .then(|| ctx.lex.close_of(q).unwrap_or(q));
                        i = ctx
                            .emit_callable(
                                fname,
                                cur_contract,
                                t.off,
                                sig_end,
                                &mut meta,
                                kind,
                                if !is_priv { SYM_FLAG_EXPORTED } else { 0 },
                                attr_ln,
                                decl_ln,
                                decl_ln,
                                q,
                                params,
                                fname.starts_with(b"test"),
                                &mut locals,
                            )
                            .max(i + 2)
                            .min(n);
                        if let Some(ecb) = sol_enum_cb {
                            let esp = ctx.out.push_bytes(fname);
                            emit_brace_enum_variants(
                                ctx,
                                esp,
                                q,
                                ecb,
                                false,
                                SYM_FLAG_EXPORTED,
                                false,
                            );
                        }
                    }
                    b"type"
                        if i + 3 < n
                            && toks[i + 1].kind == TKind::Ident
                            && toks[i + 2].kind == TKind::Ident
                            && toks[i + 2].slice(ctx.src) == b"is" =>
                    {
                        let tname = toks[i + 1].slice(ctx.src);
                        let semi = skip_to_semi(ctx.lex, i + 3, n);
                        let sig_last = semi.saturating_sub(1).max(i + 1);
                        let sig_end = toks[sig_last].off + toks[sig_last].len as u32;
                        let end_ln =
                            if semi < n { ctx.line(toks[semi].off).max(decl_ln) } else { decl_ln };
                        let ta_id = ctx.emit_sym(
                            tname,
                            cur_contract,
                            t.off,
                            sig_end,
                            meta.doc,
                            Span32::default(),
                            SymKind::TypeAlias,
                            SYM_FLAG_EXPORTED,
                            attr_ln,
                            decl_ln,
                            end_ln,
                            false,
                        );
                        ctx.emit_pascal_type_refs(i + 3, semi, ta_id, tname, false, false);
                        meta.clear();
                        i = (semi + 1).min(n);
                    }
                    _ => {
                        if !matches!(kw, b"pragma" | b"using" | b"return" | b"emit" | b"revert") {
                            let mut h = i;
                            let h_lim = (i + 32).min(n);
                            let mut saw_const_or_immut = false;
                            let mut is_priv = false;
                            let mut has_paren = false;
                            while h < h_lim
                                && !matches!(
                                    toks[h].kind,
                                    TKind::Eq | TKind::Semi | TKind::LBrace | TKind::RBrace
                                )
                            {
                                if toks[h].kind == TKind::LBrack
                                    && let Some(cb) = ctx.lex.close_of(h)
                                {
                                    h = cb + 1;
                                    continue;
                                }
                                if toks[h].kind == TKind::LParen {
                                    has_paren = true;
                                    break;
                                }
                                if toks[h].kind == TKind::Ident {
                                    match toks[h].slice(ctx.src) {
                                        b"constant" | b"immutable" => saw_const_or_immut = true,
                                        b"private" | b"internal" => is_priv = true,
                                        _ => {}
                                    }
                                }
                                h += 1;
                            }
                            if !has_paren
                                && h > i + 1
                                && h < n
                                && matches!(toks[h].kind, TKind::Eq | TKind::Semi)
                                && toks[h - 1].kind == TKind::Ident
                            {
                                let semi = if toks[h].kind == TKind::Semi {
                                    h
                                } else {
                                    skip_to_semi(ctx.lex, h + 1, n)
                                };
                                let vname = toks[h - 1].slice(ctx.src);
                                let mut enc_sym = cur_contract_sym;
                                if saw_const_or_immut
                                    && !matches!(
                                        vname,
                                        b"constant"
                                            | b"immutable"
                                            | b"public"
                                            | b"private"
                                            | b"internal"
                                            | b"override"
                                    )
                                {
                                    let end_ln = if semi < n {
                                        ctx.line(toks[semi].off).max(decl_ln)
                                    } else {
                                        decl_ln
                                    };
                                    let sig_end = toks[h - 1].off + toks[h - 1].len as u32;
                                    enc_sym = ctx.emit_sym(
                                        vname,
                                        cur_contract,
                                        t.off,
                                        sig_end,
                                        meta.doc,
                                        Span32::default(),
                                        SymKind::Constant,
                                        if !is_priv { SYM_FLAG_EXPORTED } else { 0 },
                                        attr_ln,
                                        decl_ln,
                                        end_ln,
                                        false,
                                    );
                                }
                                if cur_contract.len > 0 {
                                    let mut cc_tmp = [0u8; 128];
                                    let cc_sl = {
                                        let cb = ctx.out.bytes_at(cur_contract);
                                        let l = cb.len().min(cc_tmp.len());
                                        cc_tmp[..l].copy_from_slice(&cb[..l]);
                                        l
                                    };
                                    ctx.emit_pascal_type_refs(
                                        i,
                                        h,
                                        enc_sym,
                                        &cc_tmp[..cc_sl],
                                        false,
                                        false,
                                    );
                                }
                                if toks[h].kind == TKind::Eq && semi > h {
                                    locals.clear();
                                    scan_body_calls(ctx, enc_sym, h, semi, false, &mut locals);
                                }
                                meta.clear();
                                i = (semi + 1).min(n);
                                continue;
                            }
                        }
                        meta.clear();
                        i += 1;
                    }
                }
            }
            _ => {
                if matches!(t.kind, TKind::LBrace | TKind::RBrace | TKind::Semi) {
                    meta.clear();
                }
                i += 1;
            }
        }
    }
}
