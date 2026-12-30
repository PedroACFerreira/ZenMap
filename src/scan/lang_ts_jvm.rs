//! Structural extractors for TypeScript / TSX / JavaScript, Java, and Solidity.

use crate::{
    model::{
        ExtractedImport, IMP_FLAG_DEFAULT, IMP_FLAG_REEXPORT, IMP_FLAG_WILDCARD, RefKind,
        SYM_FLAG_ASYNC, SYM_FLAG_EXPORTED, SYM_FLAG_PROTOTYPE, SYM_FLAG_REEXPORT, Span32, SymKind,
        truncate_utf8_bytes,
    },
    scan::{
        lang_brace::{
            ExtractCtx, LocalSet, ScopeFrame, ScopeStack, collect_param_locals,
            is_non_call_keyword, scan_body_calls, scan_stmt_calls,
        },
        lex::{LexScratch, TKind, TOK_FLAG_FAT_ARROW, Tok},
    },
};

fn strip_quotes(raw: &[u8]) -> &[u8] {
    if raw.len() >= 2 && matches!(raw[0], b'"' | b'\'' | b'`') && raw[raw.len() - 1] == raw[0] {
        &raw[1..raw.len() - 1]
    } else if raw.len() >= 3 && raw[0] == b'`' && raw.ends_with(b"${") {
        // Template head segment `` `/users/${` `` -> `/users/`
        &raw[1..raw.len() - 2]
    } else if !raw.is_empty() && matches!(raw[0], b'"' | b'\'' | b'`') {
        &raw[1..]
    } else {
        raw
    }
}

/// Skips an optional TypeScript `: ReturnType` annotation after `)` (jumping over inline `{ a: T }`
/// object types, tuples `[...]`, function types `(...) => ...`, and generics `<...>`), stopping at
/// the function body `{`, arrow `=>`, `;`, or an ASI newline / declaration boundary.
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
            TKind::Arrow if (toks[r].flags & TOK_FLAG_FAT_ARROW) != 0 => {
                // In `const f = (): R => ...`, `=>` ends the return type EXCEPT when preceded by `)` of a function type `(): () => void => ...`
                return r;
            }
            TKind::LBrace => {
                // Distinguish `: { a: number } { body }` / `: { a: number } =>` / `: A | { b: number } { body }`
                // from `function f(): RetType { body }`!
                // An `{` is an inline object return type ONLY if directly after `:` or union/intersection `|`/`&`!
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
                    // Function return type `: (x: number) => boolean` consumes its own `=>`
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
                // Generic return type `Promise<{ a: string; b: number }>` — jump over nested `{}`/`()`/`[]`
                // inside `<...>` so `;` inside an object type never aborts `<...>` prematurely!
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
        if crate::simd::line_for_offset(ctx_lines, toks[r].off, &mut hint) > max_line {
            break;
        }
        r += 1;
    }
    r
}

/// Only consumes trailing `TKind::Doc` tokens after a signature when they precede `{` or `;`,
/// never stealing the next declaration's JSDoc on semicolon-free ASI prototypes/overloads!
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
    toks: &[Tok],
    at_idx: usize,
    route_out: &mut Vec<u8>,
) -> usize {
    let n = toks.len();
    let mut p = at_idx + 1;
    let mut dec_name: &[u8] = b"";
    while p < n && (toks[p].kind == TKind::Ident || toks[p].kind == TKind::Dot) {
        if toks[p].kind == TKind::Ident {
            dec_name = toks[p].slice(src);
        }
        p += 1;
    }
    if p < n && toks[p].kind == TKind::LParen {
        let Some(cp) = lex.close_of(p) else {
            return p + 1;
        };
        // NestJS / Java Spring / Angular HTTP route decorators: `@Get('/users')`
        if matches!(
            dec_name,
            b"Get"
                | b"Post"
                | b"Put"
                | b"Delete"
                | b"Patch"
                | b"GetMapping"
                | b"PostMapping"
                | b"RequestMapping"
        ) {
            for t in &toks[p + 1..cp] {
                if t.kind == TKind::Str {
                    route_out.clear();
                    let verb = dec_name.strip_suffix(b"Mapping").unwrap_or(dec_name);
                    for &c in verb {
                        route_out.push(c.to_ascii_uppercase());
                    }
                    route_out.push(b' ');
                    let path_b = strip_quotes(t.slice(src));
                    route_out.extend_from_slice(truncate_utf8_bytes(path_b, 64));
                    break;
                }
            }
        }
        return cp + 1;
    }
    p
}

// ==================== TYPESCRIPT / TSX / JAVASCRIPT ====================
pub(crate) fn extract_ts_js(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut scopes = ScopeStack::new();
    let mut pending_doc: Option<Tok> = None;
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
            TKind::Doc => {
                let ln = ctx.line(t.off);
                pending_attr_line.get_or_insert(ln);
                if pending_doc.is_none() {
                    pending_doc = Some(t);
                }
                i += 1;
            }
            TKind::At => {
                let ln = ctx.line(t.off);
                pending_attr_line.get_or_insert(ln);
                let next_p = parse_ts_decorator(ctx.lex, ctx.src, toks, i, &mut pending_route);
                i = next_p.max(i + 1);
            }
            TKind::LBrace if scopes.is_empty() => {
                pending_doc = None;
                pending_attr_line = None;
                pending_route.clear();
                if let Some(cb) = ctx.lex.close_of(i) {
                    locals.clear();
                    scan_body_calls(ctx, u32::MAX, i, cb, ctx.out.is_test_file, &mut locals);
                    i = cb + 1;
                } else {
                    i += 1;
                }
            }
            TKind::LParen if scopes.is_empty() => {
                pending_doc = None;
                pending_attr_line = None;
                pending_route.clear();
                if let Some(cp) = ctx.lex.close_of(i) {
                    locals.clear();
                    scan_body_calls(ctx, u32::MAX, i, cp + 1, ctx.out.is_test_file, &mut locals);
                    i = cp + 1;
                } else {
                    i += 1;
                }
            }
            TKind::Ident => {
                let sig_start = t.off;
                let mut p = i;
                let mut is_exported = false;
                let mut saw_default = false;
                let mut is_async = false;

                // Consume modifiers: `export`, `default`, `declare`, `abstract`, `async`, `public`, `private`, `static`, `readonly`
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
                        | b"static" | b"readonly" | b"override" => {
                            p += 1;
                        }
                        b"async" => {
                            is_async = true;
                            p += 1;
                        }
                        _ => break,
                    }
                }

                // Class `static { ... }` initializer block OR `export default { ... }` object literal:
                // scan calls inside `{ ... }` and skip block cleanly (never misread as `export { a }`!)
                if ((cur_class.len > 0 && p > i) || (is_exported && saw_default))
                    && p < n
                    && toks[p].kind == TKind::LBrace
                {
                    let cb = ctx.lex.close_of(p).unwrap_or(p);
                    locals.clear();
                    scan_body_calls(ctx, u32::MAX, p, cb, ctx.out.is_test_file, &mut locals);
                    pending_doc = None;
                    pending_attr_line = None;
                    pending_route.clear();
                    i = cb + 1;
                    continue;
                }

                // `export * from './mod'` or `export { a, b as c } from './mod'`
                if is_exported
                    && !saw_default
                    && p < n
                    && matches!(toks[p].kind, TKind::Star | TKind::LBrace)
                {
                    let decl_ln = ctx.line(t.off);
                    parse_ts_import_or_reexport(ctx, p, true, decl_ln, &mut i);
                    pending_doc = None;
                    pending_attr_line = None;
                    pending_route.clear();
                    continue;
                }

                if p >= n || toks[p].kind != TKind::Ident {
                    pending_doc = None;
                    pending_attr_line = None;
                    pending_route.clear();
                    i = p.max(i + 1);
                    continue;
                }

                let kw = toks[p].slice(ctx.src);
                let decl_ln = ctx.line(toks[p].off);
                let attr_ln = pending_attr_line.unwrap_or(decl_ln);
                let mut flags =
                    if is_exported || cur_class.len > 0 { SYM_FLAG_EXPORTED } else { 0 };
                if is_async {
                    flags |= SYM_FLAG_ASYNC;
                }

                match kw {
                    b"import"
                        if p + 1 < n && !matches!(toks[p + 1].kind, TKind::Dot | TKind::LParen) =>
                    {
                        parse_ts_import_or_reexport(ctx, p + 1, false, decl_ln, &mut i);
                        pending_doc = None;
                        pending_attr_line = None;
                        pending_route.clear();
                    }
                    b"type"
                        if is_exported
                            && p + 1 < n
                            && matches!(toks[p + 1].kind, TKind::LBrace | TKind::Star) =>
                    {
                        parse_ts_import_or_reexport(ctx, p + 1, true, decl_ln, &mut i);
                        pending_doc = None;
                        pending_attr_line = None;
                        pending_route.clear();
                    }
                    b"function" => {
                        let mut q = p + 1;
                        if q < n && toks[q].kind == TKind::Star {
                            q += 1; // generator `function*`
                        }
                        if q < n && toks[q].kind == TKind::Ident {
                            let fname = toks[q].slice(ctx.src);
                            let mut r = q + 1;
                            let mut open_p = None;
                            let mut close_p = None;
                            let mut max_hdr_ln = decl_ln + 12;
                            while r < n && !matches!(toks[r].kind, TKind::LBrace | TKind::Semi) {
                                if toks[r].kind == TKind::LParen
                                    && let Some(cp) = ctx.lex.close_of(r)
                                {
                                    if open_p.is_none() {
                                        open_p = Some(r);
                                        close_p = Some(cp);
                                        let close_ln = ctx.line(toks[cp].off);
                                        max_hdr_ln = close_ln + 12;
                                        r = skip_doc_before_body_or_semi(
                                            toks,
                                            skip_ts_return_type(
                                                ctx.lex,
                                                ctx.src,
                                                toks,
                                                cp + 1,
                                                max_hdr_ln,
                                                ctx.line_offs,
                                            ),
                                        );
                                        // Stop right at ASI overload / `declare function` boundary!
                                        break;
                                    } else {
                                        r = cp + 1;
                                    }
                                    continue;
                                }
                                if ctx.line(toks[r].off) > max_hdr_ln {
                                    break;
                                }
                                r += 1;
                            }
                            let is_proto = !(r < n && toks[r].kind == TKind::LBrace);
                            let sig_end =
                                toks[(r - 1).max(q)].off + toks[(r - 1).max(q)].len as u32;
                            let (end_ln, body) = if r < n && toks[r].kind == TKind::LBrace {
                                let cb = ctx.lex.close_of(r).unwrap_or(r);
                                (ctx.line(toks[cb].off), Some((r, cb)))
                            } else {
                                (decl_ln, None)
                            };
                            let sym_id = ctx.emit_sym(
                                fname,
                                cur_class,
                                sig_start,
                                sig_end,
                                pending_doc.take(),
                                &pending_route,
                                SymKind::Function,
                                flags | if is_proto { SYM_FLAG_PROTOTYPE } else { 0 },
                                attr_ln,
                                decl_ln,
                                end_ln,
                                false,
                            );
                            if let Some((ob, cb)) = body {
                                locals.clear();
                                if let (Some(op), Some(cp)) = (open_p, close_p) {
                                    collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                                }
                                scan_body_calls(ctx, sym_id, ob, cb, false, &mut locals);
                                i = cb + 1;
                            } else {
                                i = if r < n && toks[r].kind == TKind::Semi {
                                    r + 1
                                } else {
                                    r.max(q + 1).min(n)
                                };
                            }
                        } else {
                            // Anonymous `export default function(...) { ... }`: scan body without leaking inner `const`s
                            let mut r = q;
                            let r_lim = (q + 256).min(n);
                            let mut open_p = None;
                            let mut close_p = None;
                            let mut max_hdr_ln = decl_ln + 12;
                            while r < r_lim
                                && !matches!(
                                    toks[r].kind,
                                    TKind::LBrace | TKind::Semi | TKind::Comma
                                )
                            {
                                if toks[r].kind == TKind::LParen
                                    && let Some(cp) = ctx.lex.close_of(r)
                                {
                                    if open_p.is_none() {
                                        open_p = Some(r);
                                        close_p = Some(cp);
                                        let close_ln = ctx.line(toks[cp].off);
                                        max_hdr_ln = close_ln + 12;
                                        r = skip_doc_before_body_or_semi(
                                            toks,
                                            skip_ts_return_type(
                                                ctx.lex,
                                                ctx.src,
                                                toks,
                                                cp + 1,
                                                max_hdr_ln,
                                                ctx.line_offs,
                                            ),
                                        );
                                        break;
                                    } else {
                                        r = cp + 1;
                                    }
                                    continue;
                                }
                                if ctx.line(toks[r].off) > max_hdr_ln {
                                    break;
                                }
                                r += 1;
                            }
                            if r < n
                                && toks[r].kind == TKind::LBrace
                                && let Some(cb) = ctx.lex.close_of(r)
                            {
                                locals.clear();
                                if let (Some(op), Some(cp)) = (open_p, close_p) {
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
                        }
                        pending_doc = None;
                        pending_attr_line = None;
                        pending_route.clear();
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
                        let mut q = p + 2;
                        let mut rel_mode = 0u8; // 1 = extends, 2 = implements
                        let mut ad = 0u32;
                        while q < n && toks[q].kind != TKind::LBrace {
                            match toks[q].kind {
                                TKind::LAngle => ad += 1,
                                TKind::RAngle => ad = ad.saturating_sub(1),
                                TKind::Ident if ad == 0 => match toks[q].slice(ctx.src) {
                                    b"extends" => rel_mode = 1,
                                    b"implements" => rel_mode = 2,
                                    target if rel_mode != 0 => {
                                        let rk = if rel_mode == 1 {
                                            RefKind::Extends
                                        } else {
                                            RefKind::Impl
                                        };
                                        ctx.emit_ref(target, cname, u32::MAX, decl_ln, rk, false);
                                    }
                                    _ => {}
                                },
                                TKind::Semi => break,
                                _ => {}
                            }
                            q += 1;
                        }
                        let sig_end =
                            toks[(q - 1).max(p + 1)].off + toks[(q - 1).max(p + 1)].len as u32;
                        if q < n && toks[q].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(q).unwrap_or(q);
                            let end_ln = ctx.line(toks[cb].off);
                            let sp = ctx.out.push_bytes(cname);
                            ctx.emit_sym(
                                cname,
                                cur_class,
                                sig_start,
                                sig_end,
                                pending_doc.take(),
                                &pending_route,
                                kind,
                                flags,
                                attr_ln,
                                decl_ln,
                                end_ln,
                                false,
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
                                i = cb + 1;
                            }
                        } else {
                            i = (q + 1).min(n);
                        }
                        pending_doc = None;
                        pending_attr_line = None;
                        pending_route.clear();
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
                        ctx.emit_sym(
                            tname,
                            cur_class,
                            sig_start,
                            sig_end,
                            pending_doc.take(),
                            b"",
                            SymKind::TypeAlias,
                            flags,
                            attr_ln,
                            decl_ln,
                            end_ln,
                            false,
                        );
                        pending_doc = None;
                        pending_attr_line = None;
                        pending_route.clear();
                        // If terminated by `;`, advance past `;`; if ASI, `toks[q]` is already the next statement!
                        i = if q < n && toks[q].kind == TKind::Semi { q + 1 } else { q.max(p + 2) };
                    }
                    b"const" | b"let" | b"var" if p + 1 < n && toks[p + 1].kind == TKind::Ident => {
                        let vname = toks[p + 1].slice(ctx.src);
                        // Detect arrow function `const foo = async (a: T): R => { ... }` vs top-level constant
                        let mut q = p + 2;
                        let q_lim = (p + 2 + 256).min(n);
                        // Optional `: TypeAnnotation` before `=`
                        while q < q_lim && toks[q].kind != TKind::Eq && toks[q].kind != TKind::Semi
                        {
                            if matches!(toks[q].kind, TKind::LParen | TKind::LBrace | TKind::LBrack)
                                && let Some(cb) = ctx.lex.close_of(q)
                            {
                                q = cb + 1;
                                continue;
                            }
                            if ctx.line(toks[q].off) > decl_ln + 2 {
                                break;
                            }
                            q += 1;
                        }
                        if q < n && toks[q].kind == TKind::Eq {
                            let mut rhs = q + 1;
                            if rhs < n
                                && toks[rhs].kind == TKind::Ident
                                && toks[rhs].slice(ctx.src) == b"async"
                            {
                                flags |= SYM_FLAG_ASYNC;
                                rhs += 1;
                            }
                            // Skip optional generic `<T>` on arrow fn
                            if rhs < n && toks[rhs].kind == TKind::LAngle {
                                let mut ad = 1u32;
                                let mut probe = rhs + 1;
                                while probe < n && ad > 0 && (probe - rhs) < 24 {
                                    match toks[probe].kind {
                                        TKind::LAngle => ad += 1,
                                        TKind::RAngle => ad -= 1,
                                        _ => {}
                                    }
                                    probe += 1;
                                }
                                if ad == 0 && probe < n && toks[probe].kind == TKind::LParen {
                                    rhs = probe;
                                }
                            }
                            // Detect `(a: T): R => ...` OR single-param `x => ...` arrow function
                            type ArrowSpec<'s> = (Option<(usize, usize)>, Option<&'s [u8]>, usize);
                            let arrow_spec: Option<ArrowSpec<'_>> = if rhs < n
                                && toks[rhs].kind == TKind::LParen
                                && let Some(cp) = ctx.lex.close_of(rhs)
                            {
                                let mut fa = skip_ts_return_type(
                                    ctx.lex,
                                    ctx.src,
                                    toks,
                                    cp + 1,
                                    ctx.line(toks[cp].off) + 6,
                                    ctx.line_offs,
                                );
                                let fa_lim = (fa + 256).min(n);
                                while fa < fa_lim
                                    && !(toks[fa].kind == TKind::Arrow
                                        && (toks[fa].flags & TOK_FLAG_FAT_ARROW) != 0)
                                    && toks[fa].kind != TKind::Semi
                                    && toks[fa].kind != TKind::LBrace
                                {
                                    if ctx.line(toks[fa].off) > ctx.line(toks[cp].off) + 4 {
                                        break;
                                    }
                                    fa += 1;
                                }
                                (fa < n
                                    && toks[fa].kind == TKind::Arrow
                                    && (toks[fa].flags & TOK_FLAG_FAT_ARROW) != 0)
                                    .then_some((Some((rhs, cp)), None, fa))
                            } else if rhs + 1 < n
                                && toks[rhs].kind == TKind::Ident
                                && toks[rhs + 1].kind == TKind::Arrow
                                && (toks[rhs + 1].flags & TOK_FLAG_FAT_ARROW) != 0
                            {
                                Some((None, Some(toks[rhs].slice(ctx.src)), rhs + 1))
                            } else {
                                None
                            };

                            if let Some((paren_pair, single_param, fa)) = arrow_spec {
                                let sig_end = toks[fa - 1].off + toks[fa - 1].len as u32;
                                let body_start = fa + 1;
                                let (end_ln, body, expr_end) = if body_start < n
                                    && toks[body_start].kind == TKind::LBrace
                                {
                                    let cb = ctx.lex.close_of(body_start).unwrap_or(body_start);
                                    (ctx.line(toks[cb].off), Some((body_start, cb)), None)
                                } else {
                                    // Concise arrow expression `const f = (x) => helper(x);`
                                    let mut ee = body_start;
                                    let mut cur_ln = if body_start < n {
                                        ctx.line(toks[body_start].off)
                                    } else {
                                        decl_ln
                                    };
                                    while ee < n
                                        && !matches!(toks[ee].kind, TKind::Semi | TKind::RBrace)
                                    {
                                        if matches!(
                                            toks[ee].kind,
                                            TKind::LParen | TKind::LBrace | TKind::LBrack
                                        ) && let Some(cb) = ctx.lex.close_of(ee)
                                        {
                                            cur_ln = ctx.line(toks[cb].off + toks[cb].len as u32);
                                            ee = cb + 1;
                                            continue;
                                        }
                                        if ee > body_start && ctx.line(toks[ee].off) > cur_ln {
                                            break;
                                        }
                                        cur_ln = ctx.line(
                                            toks[ee].off + toks[ee].len.saturating_sub(1) as u32,
                                        );
                                        ee += 1;
                                    }
                                    let last_t = ee.saturating_sub(1).max(fa);
                                    (
                                        ctx.line(
                                            toks[last_t].off
                                                + toks[last_t].len.saturating_sub(1) as u32,
                                        ),
                                        None,
                                        Some(ee),
                                    )
                                };
                                let sym_id = ctx.emit_sym(
                                    vname,
                                    cur_class,
                                    sig_start,
                                    sig_end,
                                    pending_doc.take(),
                                    &pending_route,
                                    SymKind::Function,
                                    flags,
                                    attr_ln,
                                    decl_ln,
                                    end_ln,
                                    false,
                                );
                                locals.clear();
                                if let Some((op, cp)) = paren_pair {
                                    collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                                } else if let Some(sp_ident) = single_param {
                                    locals.push(crate::auth::fnv1a_64(sp_ident));
                                }
                                if let Some((ob, cb)) = body {
                                    scan_body_calls(ctx, sym_id, ob, cb, false, &mut locals);
                                    i = cb + 1;
                                } else if let Some(ee) = expr_end {
                                    scan_body_calls(ctx, sym_id, fa, ee, false, &mut locals);
                                    i = if ee < n && toks[ee].kind == TKind::Semi {
                                        ee + 1
                                    } else {
                                        ee.max(body_start)
                                    };
                                } else {
                                    i = body_start + 1;
                                }
                                pending_doc = None;
                                pending_attr_line = None;
                                pending_route.clear();
                                continue;
                            }
                        }
                        // Non-arrow `const`/`let`/`var`: skip balanced `{}`/`()`/`[]` initializer cleanly
                        let mut init_end =
                            if q < n && toks[q].kind == TKind::Eq { q + 1 } else { p + 2 };
                        let mut cur_ln = decl_ln;
                        while init_end < n
                            && !matches!(toks[init_end].kind, TKind::Semi | TKind::RBrace)
                        {
                            if matches!(
                                toks[init_end].kind,
                                TKind::LParen | TKind::LBrace | TKind::LBrack
                            ) && let Some(cb) = ctx.lex.close_of(init_end)
                            {
                                cur_ln =
                                    ctx.line(toks[cb].off + toks[cb].len.saturating_sub(1) as u32);
                                init_end = cb + 1;
                                continue;
                            }
                            if init_end > q + 1 && ctx.line(toks[init_end].off) > cur_ln {
                                break;
                            }
                            cur_ln = ctx.line(
                                toks[init_end].off + toks[init_end].len.saturating_sub(1) as u32,
                            );
                            init_end += 1;
                        }
                        let end_ln = if init_end > p + 1 {
                            let lt = (init_end - 1).min(n - 1);
                            ctx.line(toks[lt].off + toks[lt].len.saturating_sub(1) as u32)
                                .max(decl_ln)
                        } else {
                            decl_ln
                        };
                        if scopes.is_empty() && (is_exported || kw == b"const") {
                            let sig_end = toks[p + 1].off + toks[p + 1].len as u32;
                            ctx.emit_sym(
                                vname,
                                cur_class,
                                sig_start,
                                sig_end,
                                pending_doc.take(),
                                b"",
                                SymKind::Constant,
                                flags,
                                attr_ln,
                                decl_ln,
                                end_ln,
                                false,
                            );
                        }
                        if q < n && toks[q].kind == TKind::Eq && init_end > q {
                            locals.clear();
                            scan_body_calls(ctx, u32::MAX, q, init_end, false, &mut locals);
                        }
                        pending_doc = None;
                        pending_attr_line = None;
                        pending_route.clear();
                        i = if init_end < n && toks[init_end].kind == TKind::Semi {
                            init_end + 1
                        } else {
                            init_end.max(p + 2)
                        };
                    }
                    _ if cur_class.len > 0 && !is_non_call_keyword(ctx.lang, kw) => {
                        // Class method `[get|set] methodName<T>(...): Ret { ... }`
                        let mut m_idx = p;
                        if matches!(kw, b"get" | b"set")
                            && m_idx + 1 < n
                            && toks[m_idx + 1].kind == TKind::Ident
                        {
                            m_idx += 1;
                        }
                        let mname = toks[m_idx].slice(ctx.src);
                        let mut q = m_idx + 1;
                        // Skip TypeScript optional `?` or definite assignment `!` on class methods/fields
                        while q < n
                            && (toks[q].kind == TKind::Bang
                                || (toks[q].kind == TKind::Other && toks[q].slice(ctx.src) == b"?"))
                        {
                            q += 1;
                        }
                        if q < n && toks[q].kind == TKind::LAngle {
                            let mut ad = 1u32;
                            q += 1;
                            let q_lim = (q + 256).min(n);
                            while q < q_lim && ad > 0 {
                                match toks[q].kind {
                                    TKind::LAngle => ad += 1,
                                    TKind::RAngle => ad -= 1,
                                    TKind::LParen | TKind::LBrace | TKind::Semi => break,
                                    _ => {}
                                }
                                q += 1;
                            }
                        }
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
                                let has_body = r < n && toks[r].kind == TKind::LBrace;
                                let is_proto = !has_body;
                                let mkind = if mname == b"constructor" {
                                    SymKind::Constructor
                                } else {
                                    SymKind::Method
                                };
                                let sig_end =
                                    toks[(r - 1).max(cp)].off + toks[(r - 1).max(cp)].len as u32;
                                let (end_ln, body) = if has_body {
                                    let cb = ctx.lex.close_of(r).unwrap_or(r);
                                    (ctx.line(toks[cb].off), Some((r, cb)))
                                } else {
                                    (close_ln, None)
                                };
                                let sym_id = ctx.emit_sym(
                                    mname,
                                    cur_class,
                                    sig_start,
                                    sig_end,
                                    pending_doc.take(),
                                    &pending_route,
                                    mkind,
                                    flags | if is_proto { SYM_FLAG_PROTOTYPE } else { 0 },
                                    attr_ln,
                                    decl_ln,
                                    end_ln,
                                    false,
                                );
                                if let Some((ob, cb)) = body {
                                    locals.clear();
                                    collect_param_locals(ctx.src, toks, q, cp, &mut locals);
                                    scan_body_calls(ctx, sym_id, ob, cb, false, &mut locals);
                                    i = cb + 1;
                                } else {
                                    i = if r < n && toks[r].kind == TKind::Semi {
                                        r + 1
                                    } else {
                                        r.max(cp + 1).min(n)
                                    };
                                }
                                pending_doc = None;
                                pending_attr_line = None;
                                pending_route.clear();
                                continue;
                            }
                        } else if q < n
                            && matches!(toks[q].kind, TKind::Eq | TKind::Colon | TKind::Semi)
                        {
                            // Class field declaration (`prop = init(() => {})`): skip past field initializer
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
                            pending_doc = None;
                            pending_attr_line = None;
                            pending_route.clear();
                            i = if fe < n && toks[fe].kind == TKind::Semi {
                                fe + 1
                            } else {
                                fe.max(p + 1)
                            };
                            continue;
                        }
                        pending_doc = None;
                        pending_attr_line = None;
                        pending_route.clear();
                        i = p + 1;
                    }
                    _ => {
                        // Top-level Express/Fastify route registration `app.get('/path', handler)` or Jest `describe`/`test`
                        if scopes.is_empty()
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
                                    let mut rbuf =
                                        Vec::with_capacity(verb.len() + 1 + path_b.len());
                                    for &c in verb {
                                        rbuf.push(c.to_ascii_uppercase());
                                    }
                                    rbuf.push(b' ');
                                    rbuf.extend_from_slice(path_b);
                                    // Record handler reference if identifier passed as arg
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
                                        &rbuf,
                                        Span32::default(),
                                        toks[p].off,
                                        toks[p + 4].off + toks[p + 4].len as u32,
                                        None,
                                        &rbuf,
                                        SymKind::Endpoint,
                                        SYM_FLAG_EXPORTED,
                                        decl_ln,
                                        decl_ln,
                                        route_end_ln,
                                        false,
                                    );
                                    i = cp + 1;
                                    continue;
                                }
                            }
                        }
                        // Top-level call statement (`describe('suite', () => { ... })`, `main()`):
                        // index nested calls (`scan_stmt_calls` starts AT `p`!) and skip balanced
                        // `( ... )` so callback `const`s don't leak; if no `(` follows a `.ident`
                        // chain, advance `i = ce` so `a.a.a...` stays strictly `O(N)`!
                        if scopes.is_empty() && !is_non_call_keyword(ctx.lang, kw) {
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
                                pending_doc = None;
                                pending_attr_line = None;
                                pending_route.clear();
                                i = cp + 1;
                                continue;
                            }
                            pending_doc = None;
                            pending_attr_line = None;
                            pending_route.clear();
                            i = ce;
                            continue;
                        }
                        pending_doc = None;
                        pending_attr_line = None;
                        pending_route.clear();
                        i = p + 1;
                    }
                }
            }
            _ => {
                pending_doc = None;
                pending_attr_line = None;
                pending_route.clear();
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
    // Side-effect import `import './polyfill'`
    if !is_reexport && p < n && toks[p].kind == TKind::Str {
        let ms = ctx.out.push_bytes(strip_quotes(toks[p].slice(ctx.src)));
        ctx.out.imports.push(ExtractedImport {
            module_spec: ms,
            imported_sym: Span32::default(),
            local_alias: Span32::default(),
            line,
            flags: 0,
        });
        p += 1;
        if p < n && toks[p].kind == TKind::Semi {
            p += 1;
        }
        *next_i = p;
        return;
    }
    // CommonJS TypeScript `import foo = require('./bar')` / `export import foo = require('./bar')`
    if p + 4 < n
        && toks[p].kind == TKind::Ident
        && toks[p + 1].kind == TKind::Eq
        && toks[p + 2].kind == TKind::Ident
        && toks[p + 2].slice(ctx.src) == b"require"
        && toks[p + 3].kind == TKind::LParen
        && toks[p + 4].kind == TKind::Str
    {
        let al = ctx.out.push_bytes(toks[p].slice(ctx.src));
        let ms = ctx.out.push_bytes(strip_quotes(toks[p + 4].slice(ctx.src)));
        ctx.out.imports.push(ExtractedImport {
            module_spec: ms,
            imported_sym: Span32::default(),
            local_alias: al,
            line,
            flags: if is_reexport { IMP_FLAG_REEXPORT } else { 0 },
        });
        let mut end_p = ctx.lex.close_of(p + 3).map_or(p + 5, |cp| cp + 1);
        if end_p < n && toks[end_p].kind == TKind::Semi {
            end_p += 1;
        }
        *next_i = end_p;
        return;
    }

    let mut named: Vec<(&[u8], &[u8], u8)> = Vec::new();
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
                named.push((b"*", toks[p + 2].slice(ctx.src), IMP_FLAG_WILDCARD));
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
                    named.push((s, alias, 0));
                }
                k += 1;
            }
            p = cb + 1;
            // For `export { a, b }` without `from './mod'` (including semicolon-free ASI!), stop
            // right after `}` unless immediately followed by `from`!
            if p < n && toks[p].kind == TKind::Ident && toks[p].slice(ctx.src) == b"from" {
                p += 1;
            }
            break;
        }
        if toks[p].kind == TKind::Ident {
            let def_alias = toks[p].slice(ctx.src);
            named.push((b"default", def_alias, IMP_FLAG_DEFAULT));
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
        b"" as &[u8]
    };
    let ms = ctx.out.push_bytes(mod_spec);
    let base_f = if is_reexport { IMP_FLAG_REEXPORT } else { 0 };
    if saw_star_no_alias {
        ctx.out.imports.push(ExtractedImport {
            module_spec: ms,
            imported_sym: Span32::default(),
            local_alias: Span32::default(),
            line,
            flags: base_f | IMP_FLAG_WILDCARD,
        });
    }
    for (im_b, al_b, fl) in named {
        let im = ctx.out.push_bytes(im_b);
        let al = ctx.out.push_bytes(al_b);
        if !mod_spec.is_empty() {
            ctx.out.imports.push(ExtractedImport {
                module_spec: ms,
                imported_sym: im,
                local_alias: al,
                line,
                flags: base_f | fl,
            });
        }
        if is_reexport && !al_b.is_empty() {
            ctx.emit_sym(
                al_b,
                Span32::default(),
                toks[start.saturating_sub(1)].off,
                toks[(p - 1).min(n - 1)].off + toks[(p - 1).min(n - 1)].len as u32,
                None,
                b"",
                SymKind::TypeAlias,
                SYM_FLAG_EXPORTED | SYM_FLAG_REEXPORT,
                line,
                line,
                line,
                false,
            );
            ctx.emit_ref(im_b, b"", u32::MAX, line, RefKind::ReExport, false);
        }
    }
    if p < n && toks[p].kind == TKind::Semi {
        p += 1;
    }
    *next_i = p.max(start + 1);
}

// ==================== JAVA EXTRACTOR ====================
pub(crate) fn extract_java(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut scopes = ScopeStack::new();
    let mut pending_doc: Option<Tok> = None;
    let mut pending_attr_line: Option<u32> = None;
    let mut pending_route: Vec<u8> = Vec::new();
    let mut next_is_test = false;
    let mut locals = LocalSet::new();
    let mut i = 0usize;

    while i < n {
        while scopes.last().is_some_and(|s| i >= s.close_tok) {
            scopes.pop();
        }
        let cur_class = scopes.last().map(|s| s.name).unwrap_or_default();
        let t = toks[i];

        match t.kind {
            TKind::Doc => {
                let ln = ctx.line(t.off);
                pending_attr_line.get_or_insert(ln);
                if pending_doc.is_none() {
                    pending_doc = Some(t);
                }
                i += 1;
            }
            TKind::At => {
                let ln = ctx.line(t.off);
                pending_attr_line.get_or_insert(ln);
                if i + 1 < n
                    && toks[i + 1].kind == TKind::Ident
                    && toks[i + 1].slice(ctx.src) == b"Test"
                {
                    next_is_test = true;
                }
                let next_p = parse_ts_decorator(ctx.lex, ctx.src, toks, i, &mut pending_route);
                i = next_p.max(i + 1);
            }
            TKind::Ident => {
                let sig_start = t.off;
                let s = t.slice(ctx.src);
                if s == b"import" {
                    let ln = ctx.line(t.off);
                    let mut semi = i + 1;
                    while semi < n && toks[semi].kind != TKind::Semi {
                        semi += 1;
                    }
                    if semi > i + 1 {
                        let start_b = toks[i + 1].off as usize;
                        let end_b = (toks[semi - 1].off + toks[semi - 1].len as u32) as usize;
                        let spec = ctx.src[start_b..end_b].trim_ascii();
                        let spec =
                            spec.strip_prefix(b"static").map(|x| x.trim_ascii()).unwrap_or(spec);
                        let last = spec.rsplit(|&b| b == b'.').next().unwrap_or(spec);
                        let ms = ctx.out.push_bytes(spec);
                        let im = ctx.out.push_bytes(last);
                        ctx.out.imports.push(ExtractedImport {
                            module_spec: ms,
                            imported_sym: im,
                            local_alias: im,
                            line: ln,
                            flags: if last == b"*" { IMP_FLAG_WILDCARD } else { 0 },
                        });
                    }
                    pending_doc = None;
                    pending_attr_line = None;
                    pending_route.clear();
                    i = (semi + 1).min(n);
                    continue;
                }
                if s == b"package" {
                    while i < n && toks[i].kind != TKind::Semi {
                        i += 1;
                    }
                    pending_doc = None;
                    pending_attr_line = None;
                    pending_route.clear();
                    i = (i + 1).min(n);
                    continue;
                }

                let mut p = i;
                let mut is_private = false;
                loop {
                    if p >= n {
                        break;
                    }
                    // Allow inline Java annotations (`private @Nullable User load(...)`) inside modifiers!
                    if toks[p].kind == TKind::At {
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
                        b"non"
                            if p + 2 < n
                                && toks[p + 1].kind == TKind::Other
                                && toks[p + 1].slice(ctx.src) == b"-"
                                && toks[p + 2].kind == TKind::Ident
                                && toks[p + 2].slice(ctx.src) == b"sealed" =>
                        {
                            p += 3;
                        }
                        b"public" | b"protected" | b"static" | b"final" | b"abstract"
                        | b"synchronized" | b"default" | b"sealed" => p += 1,
                        _ => break,
                    }
                }
                if p < n && toks[p].kind == TKind::LAngle {
                    let mut ad = 1u32;
                    p += 1;
                    while p < n && ad > 0 {
                        match toks[p].kind {
                            TKind::LAngle => ad += 1,
                            TKind::RAngle => ad -= 1,
                            TKind::LBrace | TKind::Semi => break,
                            _ => {}
                        }
                        p += 1;
                    }
                }
                // Java `static { ... }` or instance `{ ... }` initializer block
                if !scopes.is_empty() && p < n && toks[p].kind == TKind::LBrace {
                    if let Some(cb) = ctx.lex.close_of(p) {
                        locals.clear();
                        scan_body_calls(ctx, u32::MAX, p, cb, false, &mut locals);
                        i = cb + 1;
                    } else {
                        i = p + 1;
                    }
                    continue;
                }
                if p >= n || toks[p].kind != TKind::Ident {
                    i = p.max(i + 1);
                    continue;
                }
                let kw = toks[p].slice(ctx.src);
                let decl_ln = ctx.line(toks[p].off);
                let attr_ln = pending_attr_line.unwrap_or(decl_ln);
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
                    let mut q = p + 2;
                    let q_lim = (p + 2 + 512).min(n);
                    let mut rel = 0u8;
                    let mut ad = 0u32;
                    while q < q_lim && toks[q].kind != TKind::LBrace {
                        match toks[q].kind {
                            TKind::LAngle => ad += 1,
                            TKind::RAngle => ad = ad.saturating_sub(1),
                            TKind::LParen => {
                                if let Some(cp) = ctx.lex.close_of(q) {
                                    q = cp + 1;
                                    continue;
                                }
                            }
                            TKind::Ident if ad == 0 => match toks[q].slice(ctx.src) {
                                b"extends" => rel = 1,
                                b"implements" => rel = 2,
                                b"permits" => rel = 0,
                                target if rel != 0 => {
                                    ctx.emit_ref(
                                        target,
                                        cname,
                                        u32::MAX,
                                        decl_ln,
                                        if rel == 1 { RefKind::Extends } else { RefKind::Impl },
                                        false,
                                    );
                                }
                                _ => {}
                            },
                            _ => {}
                        }
                        q += 1;
                    }
                    let sig_end =
                        toks[(q - 1).max(p + 1)].off + toks[(q - 1).max(p + 1)].len as u32;
                    if q < n && toks[q].kind == TKind::LBrace {
                        let cb = ctx.lex.close_of(q).unwrap_or(q);
                        let end_ln = ctx.line(toks[cb].off);
                        let sp = ctx.out.push_bytes(cname);
                        ctx.emit_sym(
                            cname,
                            cur_class,
                            sig_start,
                            sig_end,
                            pending_doc.take(),
                            &pending_route,
                            kind,
                            flags,
                            attr_ln,
                            decl_ln,
                            end_ln,
                            next_is_test,
                        );
                        scopes.push(ScopeFrame {
                            close_tok: cb,
                            name: sp,
                            is_test_mod: next_is_test,
                            is_type_body: true,
                            members_exported: false,
                        });
                        if kind == SymKind::Enum {
                            // Advance past Java enum constant list (`OK(200), FAIL(500);` or `A(1), B(2) }`)
                            // up to the first top-level `;` or closing `}` so `OK(200)` never hijacks methods!
                            let mut ce = q + 1;
                            while ce < cb && toks[ce].kind != TKind::Semi {
                                if matches!(
                                    toks[ce].kind,
                                    TKind::LParen | TKind::LBrace | TKind::LBrack
                                ) && let Some(inner_cb) = ctx.lex.close_of(ce)
                                {
                                    ce = inner_cb + 1;
                                    continue;
                                }
                                ce += 1;
                            }
                            locals.clear();
                            scan_body_calls(ctx, u32::MAX, q, ce, next_is_test, &mut locals);
                            i = if ce < cb && toks[ce].kind == TKind::Semi { ce + 1 } else { cb };
                        } else {
                            i = q + 1;
                        }
                        pending_attr_line = None;
                        pending_route.clear();
                        next_is_test = false;
                        continue;
                    }
                }

                // Java method or constructor inside a class/interface
                if cur_class.len > 0 {
                    let mut q = p;
                    let mut steps = 0usize;
                    let mut paren_at = None;
                    while q < n && steps <= 12 {
                        steps += 1;
                        match toks[q].kind {
                            TKind::LAngle => {
                                let mut ad = 1u32;
                                q += 1;
                                let q_lim = (q + 128).min(n);
                                while q < q_lim && ad > 0 {
                                    match toks[q].kind {
                                        TKind::LAngle => ad += 1,
                                        TKind::RAngle => ad -= 1,
                                        TKind::LBrace | TKind::Semi => break,
                                        _ => {}
                                    }
                                    q += 1;
                                }
                                if ad != 0 {
                                    break;
                                }
                            }
                            TKind::LParen if q > p && toks[q - 1].kind == TKind::Ident => {
                                paren_at = Some(q);
                                break;
                            }
                            TKind::LParen if q == p && toks[p].kind == TKind::Ident => {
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
                                let (end_ln, body) = if toks[r].kind == TKind::LBrace {
                                    let cb = ctx.lex.close_of(r).unwrap_or(r);
                                    (ctx.line(toks[cb].off), Some((r, cb)))
                                } else {
                                    (decl_ln, None)
                                };
                                let mkind = if ctx.out.bytes_at(cur_class) == mname {
                                    SymKind::Constructor
                                } else {
                                    SymKind::Method
                                };
                                let is_proto = toks[r].kind == TKind::Semi;
                                let sym_id = ctx.emit_sym(
                                    mname,
                                    cur_class,
                                    sig_start,
                                    sig_end,
                                    pending_doc.take(),
                                    &pending_route,
                                    mkind,
                                    flags | if is_proto { SYM_FLAG_PROTOTYPE } else { 0 },
                                    attr_ln,
                                    decl_ln,
                                    end_ln,
                                    next_is_test,
                                );
                                if let Some((ob, cb)) = body {
                                    locals.clear();
                                    collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                                    scan_body_calls(ctx, sym_id, ob, cb, next_is_test, &mut locals);
                                    i = cb + 1;
                                } else {
                                    i = r + 1;
                                }
                                pending_attr_line = None;
                                pending_route.clear();
                                next_is_test = false;
                                continue;
                            }
                        }
                    } else if q < n && toks[q].kind == TKind::Eq {
                        // Java field initializer (`private final Foo f = makeFoo();`): scan calls and skip to `;`
                        let mut fe = q + 1;
                        while fe < n && toks[fe].kind != TKind::Semi {
                            if matches!(
                                toks[fe].kind,
                                TKind::LParen | TKind::LBrace | TKind::LBrack
                            ) && let Some(cb) = ctx.lex.close_of(fe)
                            {
                                fe = cb + 1;
                                continue;
                            }
                            fe += 1;
                        }
                        locals.clear();
                        scan_body_calls(ctx, u32::MAX, q, fe, next_is_test, &mut locals);
                        pending_doc = None;
                        pending_attr_line = None;
                        pending_route.clear();
                        next_is_test = false;
                        i = (fe + 1).min(n);
                        continue;
                    }
                }
                pending_doc = None;
                pending_attr_line = None;
                pending_route.clear();
                next_is_test = false;
                i = p + 1;
            }
            _ => {
                if matches!(t.kind, TKind::LBrace | TKind::RBrace | TKind::Semi) {
                    pending_doc = None;
                    pending_attr_line = None;
                    pending_route.clear();
                    next_is_test = false;
                }
                i += 1;
            }
        }
    }
}

// ==================== SOLIDITY EXTRACTOR ====================
pub(crate) fn extract_solidity(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut scopes = ScopeStack::new();
    let mut pending_doc: Option<Tok> = None;
    let mut pending_doc_line: Option<u32> = None;
    let mut locals = LocalSet::new();
    let mut i = 0usize;

    while i < n {
        while scopes.last().is_some_and(|s| i >= s.close_tok) {
            scopes.pop();
        }
        let cur_contract = scopes.last().map(|s| s.name).unwrap_or_default();
        let t = toks[i];
        match t.kind {
            TKind::Doc => {
                let ln = ctx.line(t.off);
                pending_doc_line.get_or_insert(ln);
                if pending_doc.is_none() {
                    pending_doc = Some(t);
                }
                i += 1;
            }
            TKind::Ident => {
                let kw = t.slice(ctx.src);
                let decl_ln = ctx.line(t.off);
                let attr_ln = pending_doc_line.unwrap_or(decl_ln);
                match kw {
                    b"import" => {
                        let mut next_p = i + 1;
                        parse_ts_import_or_reexport(ctx, i + 1, false, decl_ln, &mut next_p);
                        i = next_p;
                        pending_doc = None;
                        pending_doc_line = None;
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
                            let mut q = p + 2;
                            let mut after_is = false;
                            while q < n && toks[q].kind != TKind::LBrace {
                                if toks[q].kind == TKind::Ident {
                                    let s = toks[q].slice(ctx.src);
                                    if s == b"is" {
                                        after_is = true;
                                    } else if after_is {
                                        ctx.emit_ref(
                                            s,
                                            cname,
                                            u32::MAX,
                                            decl_ln,
                                            RefKind::Extends,
                                            false,
                                        );
                                    }
                                } else if toks[q].kind == TKind::LParen
                                    && let Some(cp) = ctx.lex.close_of(q)
                                {
                                    q = cp;
                                }
                                q += 1;
                            }
                            if q < n && toks[q].kind == TKind::LBrace {
                                let cb = ctx.lex.close_of(q).unwrap_or(q);
                                let end_ln = ctx.line(toks[cb].off);
                                let sig_end = toks[q - 1].off + toks[q - 1].len as u32;
                                let sp = ctx.out.push_bytes(cname);
                                ctx.emit_sym(
                                    cname,
                                    cur_contract,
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
                                scopes.push(ScopeFrame {
                                    close_tok: cb,
                                    name: sp,
                                    is_test_mod: false,
                                    is_type_body: true,
                                    members_exported: false,
                                });
                                i = q + 1;
                            } else {
                                i = q + 1;
                            }
                        } else {
                            i += 1;
                        }
                        pending_doc = None;
                        pending_doc_line = None;
                    }
                    b"constructor" if cur_contract.len > 0 => {
                        let mut q = i + 1;
                        let mut open_p = None;
                        let mut close_p = None;
                        while q < n && !matches!(toks[q].kind, TKind::LBrace | TKind::Semi) {
                            if toks[q].kind == TKind::LParen
                                && let Some(cp) = ctx.lex.close_of(q)
                            {
                                if open_p.is_none() {
                                    open_p = Some(q);
                                    close_p = Some(cp);
                                }
                                q = cp + 1;
                                continue;
                            }
                            q += 1;
                        }
                        let sig_end = toks[(q - 1).max(i)].off + toks[(q - 1).max(i)].len as u32;
                        let (end_ln, body) = if q < n && toks[q].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(q).unwrap_or(q);
                            (ctx.line(toks[cb].off), Some((q, cb)))
                        } else {
                            (decl_ln, None)
                        };
                        let sym_id = ctx.emit_sym(
                            b"constructor",
                            cur_contract,
                            t.off,
                            sig_end,
                            pending_doc.take(),
                            b"",
                            SymKind::Constructor,
                            SYM_FLAG_EXPORTED,
                            attr_ln,
                            decl_ln,
                            end_ln,
                            false,
                        );
                        if let Some((ob, cb)) = body {
                            locals.clear();
                            if let (Some(op), Some(cp)) = (open_p, close_p) {
                                collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                            }
                            scan_body_calls(ctx, sym_id, ob, cb, false, &mut locals);
                            i = cb + 1;
                        } else {
                            i = (q + 1).min(n);
                        }
                        pending_doc = None;
                        pending_doc_line = None;
                    }
                    b"function" | b"modifier" | b"event" | b"error" | b"struct" | b"enum" => {
                        if i + 1 < n && toks[i + 1].kind == TKind::Ident {
                            let fname = toks[i + 1].slice(ctx.src);
                            let kind = match kw {
                                b"struct" => SymKind::Struct,
                                b"enum" => SymKind::Enum,
                                b"event" => SymKind::Event,
                                b"error" => SymKind::ErrorDef,
                                b"modifier" => SymKind::Modifier,
                                _ => {
                                    if cur_contract.len > 0 {
                                        SymKind::Method
                                    } else {
                                        SymKind::Function
                                    }
                                }
                            };
                            let mut q = i + 2;
                            let mut is_priv = false;
                            let mut open_p = None;
                            let mut close_p = None;
                            while q < n && !matches!(toks[q].kind, TKind::LBrace | TKind::Semi) {
                                if toks[q].kind == TKind::LParen
                                    && let Some(cp) = ctx.lex.close_of(q)
                                {
                                    if open_p.is_none() {
                                        open_p = Some(q);
                                        close_p = Some(cp);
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
                            let is_proto = !(q < n && toks[q].kind == TKind::LBrace)
                                && matches!(kind, SymKind::Function | SymKind::Method);
                            let sig_end =
                                toks[(q - 1).max(i + 1)].off + toks[(q - 1).max(i + 1)].len as u32;
                            let (end_ln, body) = if q < n && toks[q].kind == TKind::LBrace {
                                let cb = ctx.lex.close_of(q).unwrap_or(q);
                                (ctx.line(toks[cb].off), Some((q, cb)))
                            } else {
                                (decl_ln, None)
                            };
                            let sym_id = ctx.emit_sym(
                                fname,
                                cur_contract,
                                t.off,
                                sig_end,
                                pending_doc.take(),
                                b"",
                                kind,
                                (if !is_priv { SYM_FLAG_EXPORTED } else { 0 })
                                    | (if is_proto { SYM_FLAG_PROTOTYPE } else { 0 }),
                                attr_ln,
                                decl_ln,
                                end_ln,
                                fname.starts_with(b"test"),
                            );
                            if let Some((ob, cb)) = body {
                                if matches!(
                                    kind,
                                    SymKind::Function | SymKind::Method | SymKind::Modifier
                                ) {
                                    locals.clear();
                                    if let (Some(op), Some(cp)) = (open_p, close_p) {
                                        collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                                    }
                                    scan_body_calls(
                                        ctx,
                                        sym_id,
                                        ob,
                                        cb,
                                        fname.starts_with(b"test"),
                                        &mut locals,
                                    );
                                }
                                i = cb + 1;
                            } else {
                                i = (q + 1).min(n);
                            }
                        } else {
                            i += 1;
                        }
                        pending_doc = None;
                        pending_doc_line = None;
                    }
                    _ => {
                        pending_doc = None;
                        pending_doc_line = None;
                        i += 1;
                    }
                }
            }
            _ => {
                if matches!(t.kind, TKind::LBrace | TKind::RBrace | TKind::Semi) {
                    pending_doc = None;
                    pending_doc_line = None;
                }
                i += 1;
            }
        }
    }
}
