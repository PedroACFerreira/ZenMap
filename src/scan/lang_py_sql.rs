//! Structural extractors for Python (indentation-paired scopes, `@decorator` routes, docstrings,
//! multiline type hints) and SQL (`CREATE TABLE/VIEW/FUNCTION/TRIGGER/INDEX`, `FROM`/`JOIN`, `$$`).

use crate::{
    auth::fnv1a_64,
    model::{
        ExtractedImport, IMP_FLAG_WILDCARD, Lang, ParsedUnit, RefKind, SYM_FLAG_ASYNC,
        SYM_FLAG_EXPORTED, SYM_FLAG_TEST, Span32, SymKind, truncate_utf8_bytes,
    },
    scan::{
        lang_brace::{ExtractCtx, LocalSet, ScopeFrame, ScopeStack, collect_param_locals},
        lex::{LexScratch, TKind},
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
        // Skip nested `class` blocks; for nested `def`, skip its header `(params):` so its name isn't
        // recorded as a call, then let its body calls be attributed to `enclosing_sym`!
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
            // Track simple statement-level assignment `x = ...` (`paren_depth == 0`, NEVER `foo(x=1)`!)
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
                    let clean_q = if matches!(q, b"self" | b"cls") { b"" as &[u8] } else { q };
                    (clean_q, true)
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

pub fn extract_python(
    src: &[u8],
    rel_slash: &str,
    scratch: &mut crate::scan::ScannerScratch,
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
    let mut pending_attr_line: Option<u32> = None;
    let mut pending_route: Vec<u8> = Vec::new();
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
                pending_attr_line.get_or_insert(ln);
                // `@router.get("/items")` or `@app.route("/items", methods=["POST"])`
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
                                    pending_route.clear();
                                    for &c in last_ident {
                                        pending_route.push(c.to_ascii_uppercase());
                                    }
                                    pending_route.push(b' ');
                                    pending_route
                                        .extend_from_slice(truncate_utf8_bytes(path_b, 64));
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
                let attr_ln = pending_attr_line.unwrap_or(decl_ln);

                // `from pkg.mod import a, b as c` or `import pkg.mod as m`
                if kw == b"from" || kw == b"import" {
                    parse_py_import(&mut ctx, i, decl_ln, &mut i);
                    pending_attr_line = None;
                    pending_route.clear();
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
                    let mut open_p = None;
                    let mut close_p = None;
                    if q < n
                        && toks[q].kind == TKind::LParen
                        && let Some(cp) = ctx.lex.close_of(q)
                    {
                        open_p = Some(q);
                        close_p = Some(cp);
                        q = cp + 1;
                    }
                    // Scan through optional `[T]` + `(params)` + `-> RetType` up to top-level `:`
                    if open_p.is_none()
                        && q < n
                        && toks[q].kind == TKind::LBrack
                        && let Some(gb) = ctx.lex.close_of(q)
                    {
                        q = gb + 1;
                        if q < n
                            && toks[q].kind == TKind::LParen
                            && let Some(cp) = ctx.lex.close_of(q)
                        {
                            open_p = Some(q);
                            close_p = Some(cp);
                            q = cp + 1;
                        }
                    }
                    let mut colon_idx = None;
                    let base_ln = close_p.map_or(decl_ln, |cp| ctx.line(toks[cp].off));
                    let mut max_hdr_ln = base_ln + 15;
                    while q < n && toks[q].kind != TKind::Newline && toks[q].kind != TKind::LBrace {
                        if toks[q].kind == TKind::Colon {
                            colon_idx = Some(q);
                            break;
                        } else if matches!(toks[q].kind, TKind::LBrack | TKind::LParen)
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
                        || cur_class.len > 0 && ctx.out.str_at(cur_class).starts_with("Test");
                    let mut flags = if !is_priv { SYM_FLAG_EXPORTED } else { 0 };
                    if is_async {
                        flags |= SYM_FLAG_ASYNC;
                    }
                    if is_test {
                        flags |= SYM_FLAG_TEST;
                    }

                    // Check whether `:` is followed by a multi-line indented block (`[Newline?] LBrace`)
                    // or a single-line suite (`def f(): return g()` / `def f(): ...`)!
                    let mut after_colon = colon_idx.map_or(q, |c| c + 1);
                    if after_colon < n && toks[after_colon].kind == TKind::Newline {
                        after_colon += 1;
                    }
                    let (doc_tok, end_ln, body, next_pos) = if colon_idx.is_some()
                        && after_colon < n
                        && toks[after_colon].kind == TKind::LBrace
                    {
                        let ob = after_colon;
                        let cb = ctx.lex.close_of(ob).unwrap_or(ob);
                        let last_inner = (ob + 1..cb)
                            .rev()
                            .find(|&k| !matches!(toks[k].kind, TKind::Newline | TKind::RBrace))
                            .unwrap_or(ob);
                        let end_byte =
                            toks[last_inner].off + toks[last_inner].len.saturating_sub(1) as u32;
                        let doc_t = if ob + 1 < cb && toks[ob + 1].kind == TKind::Str {
                            Some(toks[ob + 1])
                        } else {
                            None
                        };
                        (doc_t, ctx.line(end_byte).max(decl_ln), Some((ob, cb)), cb + 1)
                    } else if let Some(ci) = colon_idx {
                        // Single-line suite: `def f(x): return helper(x)`
                        let mut le = ci + 1;
                        while le < n && toks[le].kind != TKind::Newline {
                            le += 1;
                        }
                        let last_t = le.saturating_sub(1).max(ci);
                        let doc_t = if ci + 1 < le && toks[ci + 1].kind == TKind::Str {
                            Some(toks[ci + 1])
                        } else {
                            None
                        };
                        (
                            doc_t,
                            ctx.line(toks[last_t].off).max(decl_ln),
                            Some((ci, le)),
                            (le + 1).min(n),
                        )
                    } else {
                        (None, decl_ln, None, (q + 1).min(n))
                    };

                    let sym_id = ctx.emit_sym(
                        fname,
                        cur_class,
                        t.off,
                        sig_end,
                        doc_tok,
                        &pending_route,
                        if cur_class.len > 0 { SymKind::Method } else { SymKind::Function },
                        flags,
                        attr_ln,
                        decl_ln,
                        end_ln,
                        is_test,
                    );
                    if let Some((ob, cb)) = body {
                        locals.clear();
                        if let (Some(op), Some(cp)) = (open_p, close_p) {
                            collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                        }
                        scan_py_body_calls(&mut ctx, sym_id, ob, cb, is_test, &mut locals);
                    }
                    i = next_pos;
                    pending_attr_line = None;
                    pending_route.clear();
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
                        // Base classes `class Foo(Base, Mixin, metaclass=...)`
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
                    while q < n && toks[q].kind != TKind::Colon && toks[q].kind != TKind::Newline {
                        if ctx.line(toks[q].off) > decl_ln + 3 {
                            break;
                        }
                        q += 1;
                    }
                    let is_test_c = cname.starts_with(b"Test");
                    let mut after_colon =
                        if q < n && toks[q].kind == TKind::Colon { q + 1 } else { q };
                    if after_colon < n && toks[after_colon].kind == TKind::Newline {
                        after_colon += 1;
                    }
                    if q < n
                        && toks[q].kind == TKind::Colon
                        && after_colon < n
                        && toks[after_colon].kind == TKind::LBrace
                    {
                        let ob = after_colon;
                        let cb = ctx.lex.close_of(ob).unwrap_or(ob);
                        let doc_t = if ob + 1 < cb && toks[ob + 1].kind == TKind::Str {
                            Some(toks[ob + 1])
                        } else {
                            None
                        };
                        let last_inner = (ob + 1..cb)
                            .rev()
                            .find(|&k| !matches!(toks[k].kind, TKind::Newline | TKind::RBrace))
                            .unwrap_or(ob);
                        let end_byte =
                            toks[last_inner].off + toks[last_inner].len.saturating_sub(1) as u32;
                        let end_ln = ctx.line(end_byte).max(decl_ln);
                        let sp = ctx.out.push_bytes(cname);
                        ctx.emit_sym(
                            cname,
                            cur_class,
                            t.off,
                            sig_end,
                            doc_t,
                            &pending_route,
                            SymKind::Class,
                            (if !cname.starts_with(b"_") { SYM_FLAG_EXPORTED } else { 0 })
                                | (if is_test_c { SYM_FLAG_TEST } else { 0 }),
                            attr_ln,
                            decl_ln,
                            end_ln,
                            is_test_c,
                        );
                        scopes.push(ScopeFrame {
                            close_tok: cb,
                            name: sp,
                            is_test_mod: is_test_c,
                            is_type_body: true,
                            members_exported: false,
                        });
                        i = ob + 1;
                    } else if q < n && toks[q].kind == TKind::Colon {
                        // Single-line class `class MyError(Exception): pass`
                        let mut le = q + 1;
                        while le < n && toks[le].kind != TKind::Newline {
                            le += 1;
                        }
                        let doc_t = if q + 1 < le && toks[q + 1].kind == TKind::Str {
                            Some(toks[q + 1])
                        } else {
                            None
                        };
                        let last_t = le.saturating_sub(1).max(q);
                        let end_ln = ctx.line(toks[last_t].off).max(decl_ln);
                        ctx.emit_sym(
                            cname,
                            cur_class,
                            t.off,
                            sig_end,
                            doc_t,
                            &pending_route,
                            SymKind::Class,
                            (if !cname.starts_with(b"_") { SYM_FLAG_EXPORTED } else { 0 })
                                | (if is_test_c { SYM_FLAG_TEST } else { 0 }),
                            attr_ln,
                            decl_ln,
                            end_ln,
                            is_test_c,
                        );
                        i = (le + 1).min(n);
                    } else {
                        i = (q + 1).min(n);
                    }
                    pending_attr_line = None;
                    pending_route.clear();
                    continue;
                }

                // Module-level `UPPER_CASE = ...` or `UPPER_CASE: Type = ...` constant at statement start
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
                        None,
                        b"",
                        SymKind::Constant,
                        if !kw.starts_with(b"_") { SYM_FLAG_EXPORTED } else { 0 },
                        decl_ln,
                        decl_ln,
                        decl_ln,
                        false,
                    );
                }
                pending_attr_line = None;
                pending_route.clear();
                i += 1;
            }
            _ => i += 1,
        }
    }
}

fn parse_py_import(ctx: &mut ExtractCtx<'_>, start: usize, line: u32, next_i: &mut usize) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    if toks[start].slice(ctx.src) == b"import" {
        let mut p = start + 1;
        let mut mod_buf = Vec::with_capacity(48);
        while p < n && toks[p].kind != TKind::Newline {
            if toks[p].kind == TKind::Ident || toks[p].kind == TKind::Dot {
                if toks[p].kind == TKind::Ident && toks[p].slice(ctx.src) == b"as" && p + 1 < n {
                    let alias = toks[p + 1].slice(ctx.src);
                    let ms = ctx.out.push_bytes(&mod_buf);
                    let al = ctx.out.push_bytes(alias);
                    ctx.out.imports.push(ExtractedImport {
                        module_spec: ms,
                        imported_sym: Span32::default(),
                        local_alias: al,
                        line,
                        flags: 0,
                    });
                    mod_buf.clear();
                    p += 2;
                    continue;
                }
                mod_buf.extend_from_slice(toks[p].slice(ctx.src));
            } else if toks[p].kind == TKind::Comma && !mod_buf.is_empty() {
                let last = mod_buf.rsplit(|&b| b == b'.').next().unwrap_or(&mod_buf);
                let ms = ctx.out.push_bytes(&mod_buf);
                let al = ctx.out.push_bytes(last);
                ctx.out.imports.push(ExtractedImport {
                    module_spec: ms,
                    imported_sym: Span32::default(),
                    local_alias: al,
                    line,
                    flags: 0,
                });
                mod_buf.clear();
            }
            p += 1;
        }
        if !mod_buf.is_empty() {
            let last = mod_buf.rsplit(|&b| b == b'.').next().unwrap_or(&mod_buf);
            let ms = ctx.out.push_bytes(&mod_buf);
            let al = ctx.out.push_bytes(last);
            ctx.out.imports.push(ExtractedImport {
                module_spec: ms,
                imported_sym: Span32::default(),
                local_alias: al,
                line,
                flags: 0,
            });
        }
        if p < n && toks[p].kind == TKind::Newline {
            p += 1;
        }
        *next_i = p;
        return;
    }

    // `from ..pkg.mod import (a, b as c)`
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
            ctx.out.imports.push(ExtractedImport {
                module_spec: ms,
                imported_sym: Span32::default(),
                local_alias: Span32::default(),
                line,
                flags: IMP_FLAG_WILDCARD,
            });
            p += 1;
        } else if toks[p].kind == TKind::Ident {
            let im_b = toks[p].slice(ctx.src);
            let al_b = if p + 2 < end_p
                && toks[p + 1].kind == TKind::Ident
                && toks[p + 1].slice(ctx.src) == b"as"
                && toks[p + 2].kind == TKind::Ident
            {
                let a = toks[p + 2].slice(ctx.src);
                p += 2;
                a
            } else {
                im_b
            };
            let im = ctx.out.push_bytes(im_b);
            let al = ctx.out.push_bytes(al_b);
            ctx.out.imports.push(ExtractedImport {
                module_spec: ms,
                imported_sym: im,
                local_alias: al,
                line,
                flags: 0,
            });
            p += 1;
        } else {
            p += 1;
        }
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

pub fn extract_sql(
    src: &[u8],
    rel_slash: &str,
    scratch: &mut crate::scan::ScannerScratch,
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
    let mut cur_fn: u32 = u32::MAX;
    let mut pending_doc: Option<crate::scan::lex::Tok> = None;
    let mut i = 0usize;

    while i < n {
        let t = toks[i];
        if t.kind == TKind::Doc {
            if pending_doc.is_none() {
                pending_doc = Some(t);
            }
            i += 1;
            continue;
        }
        if t.kind == TKind::Semi {
            pending_doc = None;
            i += 1;
            continue;
        }
        if t.kind == TKind::Ident && t.slice(ctx.src).eq_ignore_ascii_case(b"CREATE") {
            let decl_ln = ctx.line(t.off);
            let attr_ln = pending_doc.map_or(decl_ln, |d| ctx.line(d.off));
            let mut p = i + 1;
            // Skip `OR REPLACE`, `TEMP`/`TEMPORARY`, `UNIQUE`, `CONCURRENTLY`, `MATERIALIZED`, `UNLOGGED`
            while p < n && toks[p].kind == TKind::Ident {
                let w = toks[p].slice(ctx.src);
                if w.eq_ignore_ascii_case(b"OR")
                    || w.eq_ignore_ascii_case(b"REPLACE")
                    || w.eq_ignore_ascii_case(b"TEMP")
                    || w.eq_ignore_ascii_case(b"TEMPORARY")
                    || w.eq_ignore_ascii_case(b"UNIQUE")
                    || w.eq_ignore_ascii_case(b"MATERIALIZED")
                    || w.eq_ignore_ascii_case(b"UNLOGGED")
                {
                    p += 1;
                } else {
                    break;
                }
            }
            if p < n && toks[p].kind == TKind::Ident {
                let obj = toks[p].slice(ctx.src);
                let kind_opt = if obj.eq_ignore_ascii_case(b"TABLE") {
                    Some(SymKind::Table)
                } else if obj.eq_ignore_ascii_case(b"VIEW") {
                    Some(SymKind::View)
                } else if obj.eq_ignore_ascii_case(b"FUNCTION")
                    || obj.eq_ignore_ascii_case(b"PROCEDURE")
                {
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
                    // Skip `CONCURRENTLY` / `IF NOT EXISTS`
                    while q < n && toks[q].kind == TKind::Ident {
                        let w = toks[q].slice(ctx.src);
                        if w.eq_ignore_ascii_case(b"CONCURRENTLY")
                            || w.eq_ignore_ascii_case(b"IF")
                            || w.eq_ignore_ascii_case(b"NOT")
                            || w.eq_ignore_ascii_case(b"EXISTS")
                        {
                            q += 1;
                        } else {
                            break;
                        }
                    }
                    if q < n && toks[q].kind == TKind::Ident {
                        // PostgreSQL unnamed `CREATE [UNIQUE] INDEX [CONCURRENTLY] ON tbl (...)`
                        if kind == SymKind::SqlIndex
                            && toks[q].slice(ctx.src).eq_ignore_ascii_case(b"ON")
                        {
                            let mut semi = q + 1;
                            while semi < n && toks[semi].kind != TKind::Semi {
                                semi += 1;
                            }
                            scan_sql_refs_in_range(
                                &mut ctx,
                                sub_lex,
                                tier,
                                q,
                                semi,
                                u32::MAX,
                                true,
                            );
                            pending_doc = None;
                            i = (semi + 1).min(n);
                            continue;
                        }
                        // Optional `schema.object_name`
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
                        // Find end of statement `;`
                        let mut semi = q + 1;
                        let mut sig_end = name_tok.off + name_tok.len as u32;
                        if matches!(kind, SymKind::Function)
                            && semi < n
                            && toks[semi].kind == TKind::LParen
                            && let Some(cp) = ctx.lex.close_of(semi)
                        {
                            sig_end = toks[cp].off + 1;
                        }
                        while semi < n && toks[semi].kind != TKind::Semi {
                            semi += 1;
                        }
                        let end_tok = semi.min(n - 1);
                        let end_ln = ctx
                            .line(toks[end_tok].off + toks[end_tok].len.saturating_sub(1) as u32);
                        let sym_id = ctx.emit_sym(
                            sname,
                            scope_sp,
                            t.off,
                            sig_end,
                            pending_doc.take(),
                            b"",
                            kind,
                            SYM_FLAG_EXPORTED,
                            attr_ln,
                            decl_ln,
                            end_ln,
                            false,
                        );
                        if matches!(
                            kind,
                            SymKind::Function
                                | SymKind::View
                                | SymKind::Trigger
                                | SymKind::Table
                                | SymKind::SqlIndex
                        ) {
                            cur_fn = sym_id;
                        }
                        let allow_on_table = matches!(kind, SymKind::SqlIndex | SymKind::Trigger);
                        // Scan inside this statement `[q + 1 .. semi]` for `FROM`/`JOIN`/`REFERENCES`
                        // (plus `ON <table>` only on `CREATE INDEX`/`CREATE TRIGGER`) and `$$` bodies
                        scan_sql_refs_in_range(
                            &mut ctx,
                            sub_lex,
                            tier,
                            q + 1,
                            semi,
                            cur_fn,
                            allow_on_table,
                        );
                        cur_fn = u32::MAX;
                        i = (semi + 1).min(n);
                        continue;
                    }
                }
            }
        }
        // Top-level query references (`SELECT ... FROM tbl JOIN tbl2`)
        if t.kind == TKind::Ident {
            let w = t.slice(ctx.src);
            if (w.eq_ignore_ascii_case(b"FROM")
                || w.eq_ignore_ascii_case(b"JOIN")
                || w.eq_ignore_ascii_case(b"INTO")
                || w.eq_ignore_ascii_case(b"UPDATE")
                || w.eq_ignore_ascii_case(b"REFERENCES"))
                && i + 1 < n
                && toks[i + 1].kind == TKind::Ident
            {
                let mut ref_idx = i + 1;
                if ref_idx + 2 < n
                    && toks[ref_idx + 1].kind == TKind::Dot
                    && toks[ref_idx + 2].kind == TKind::Ident
                {
                    ref_idx += 2;
                }
                let rname = clean_sql_ident(toks[ref_idx].slice(ctx.src));
                if !rname.eq_ignore_ascii_case(b"SELECT") && !rname.eq_ignore_ascii_case(b"ONLY") {
                    let ln = ctx.line(toks[ref_idx].off);
                    ctx.emit_ref(rname, b"", cur_fn, ln, RefKind::Call, false);
                }
            }
        }
        pending_doc = None;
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
    let toks = &ctx.lex.toks;
    let lim = end.min(toks.len());
    let mut k = start;
    while k < lim {
        if toks[k].kind == TKind::Ident {
            let w = toks[k].slice(ctx.src);
            if (w.eq_ignore_ascii_case(b"FROM")
                || w.eq_ignore_ascii_case(b"JOIN")
                || w.eq_ignore_ascii_case(b"REFERENCES")
                || (allow_on_table && w.eq_ignore_ascii_case(b"ON")))
                && k + 1 < lim
                && toks[k + 1].kind == TKind::Ident
            {
                let mut ri = k + 1;
                if ri + 2 < lim
                    && toks[ri + 1].kind == TKind::Dot
                    && toks[ri + 2].kind == TKind::Ident
                {
                    ri += 2;
                }
                let rname = clean_sql_ident(toks[ri].slice(ctx.src));
                if !rname.eq_ignore_ascii_case(b"DELETE")
                    && !rname.eq_ignore_ascii_case(b"UPDATE")
                    && !rname.eq_ignore_ascii_case(b"SELECT")
                    && !rname.eq_ignore_ascii_case(b"CONFLICT")
                    && !rname.eq_ignore_ascii_case(b"ONLY")
                {
                    let ln = ctx.line(toks[ri].off);
                    ctx.emit_ref(rname, b"", enclosing_sym, ln, RefKind::Call, false);
                }
            }
        } else if toks[k].kind == TKind::DollarBody {
            // Scan inner PostgreSQL `$tag$ ... $tag$` body via O(log K) offset lookup on `dollar_spans`
            // (supports arbitrarily many functions and bodies > 64 KiB without u8 index wrap!)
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
            crate::scan::lex::tokenize(raw, Lang::Sql, tier, sub_lex);
            let itoks = &sub_lex.toks;
            let mut m = 0usize;
            while m < itoks.len() {
                if itoks[m].kind == TKind::Ident {
                    let iw = itoks[m].slice(raw);
                    if (iw.eq_ignore_ascii_case(b"FROM")
                        || iw.eq_ignore_ascii_case(b"JOIN")
                        || iw.eq_ignore_ascii_case(b"INTO")
                        || iw.eq_ignore_ascii_case(b"UPDATE")
                        || iw.eq_ignore_ascii_case(b"PERFORM"))
                        && m + 1 < itoks.len()
                        && itoks[m + 1].kind == TKind::Ident
                    {
                        let mut ri = m + 1;
                        if ri + 2 < itoks.len()
                            && itoks[ri + 1].kind == TKind::Dot
                            && itoks[ri + 2].kind == TKind::Ident
                        {
                            ri += 2;
                        }
                        let rname = clean_sql_ident(itoks[ri].slice(raw));
                        if !rname.eq_ignore_ascii_case(b"SELECT")
                            && !rname.eq_ignore_ascii_case(b"ONLY")
                        {
                            let ln = ctx.line(body_base_off.saturating_add(itoks[ri].off));
                            ctx.emit_ref(rname, b"", enclosing_sym, ln, RefKind::Call, false);
                        }
                    } else if m + 1 < itoks.len()
                        && itoks[m + 1].kind == TKind::LParen
                        && !iw.eq_ignore_ascii_case(b"COALESCE")
                        && !iw.eq_ignore_ascii_case(b"COUNT")
                        && !iw.eq_ignore_ascii_case(b"SUM")
                        && !iw.eq_ignore_ascii_case(b"NOW")
                        && !iw.eq_ignore_ascii_case(b"VALUES")
                        && !iw.eq_ignore_ascii_case(b"IF")
                        && !iw.eq_ignore_ascii_case(b"RAISE")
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
                m += 1;
            }
        }
        k += 1;
    }
}
