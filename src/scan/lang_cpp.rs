//! Structural declaration, preprocessor, class/namespace, and shadowed-scope call extractor for C and C++.

use crate::{
    model::{
        ExtractedImport, RefKind, SYM_FLAG_EXPORTED, SYM_FLAG_PROTOTYPE, Span32, SymKind,
        truncate_utf8_bytes,
    },
    scan::{
        lang_brace::{
            ExtractCtx, LocalSet, ScopeFrame, ScopeStack, collect_param_locals,
            is_non_call_keyword, scan_body_calls,
        },
        lex::{TKind, Tok},
    },
};

pub(crate) fn extract_c_cpp(ctx: &mut ExtractCtx<'_>) {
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
        let cur_scope = scopes.last().map(|s| s.name).unwrap_or_default();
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
            TKind::Preproc => {
                let raw = t.slice(ctx.src);
                let ln = ctx.line(t.off);
                let rest = raw.strip_prefix(b"#").unwrap_or(raw).trim_ascii_start();
                if let Some(inc) = rest.strip_prefix(b"include") {
                    let inc = inc.trim_ascii();
                    let path_b = if let Some(s) = inc.strip_prefix(b"\"") {
                        s.split(|&b| b == b'"').next().unwrap_or(b"")
                    } else if let Some(s) = inc.strip_prefix(b"<") {
                        s.split(|&b| b == b'>').next().unwrap_or(b"")
                    } else {
                        b""
                    };
                    if !path_b.is_empty() {
                        let ms = ctx.out.push_bytes(path_b);
                        ctx.out.imports.push(ExtractedImport {
                            module_spec: ms,
                            imported_sym: Span32::default(),
                            local_alias: Span32::default(),
                            line: ln,
                            flags: 0,
                        });
                    }
                } else if let Some(def) = rest.strip_prefix(b"define") {
                    let def = def.trim_ascii_start();
                    let name_len =
                        def.iter().take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_').count();
                    if name_len > 0 {
                        let mname = &def[..name_len];
                        // Ignore header include guards `FOO_H_` with empty replacement
                        let after = def[name_len..].trim_ascii();
                        if !(mname.ends_with(b"_H")
                            || mname.ends_with(b"_HPP")
                            || mname.ends_with(b"_INCLUDED"))
                            || !after.is_empty()
                        {
                            let end_ln = ctx.line(t.off + t.len as u32);
                            let sig_end = t.off + truncate_utf8_bytes(raw, 96).len() as u32;
                            ctx.emit_sym(
                                mname,
                                Span32::default(),
                                t.off,
                                sig_end,
                                pending_doc.take(),
                                b"",
                                SymKind::Macro,
                                SYM_FLAG_EXPORTED,
                                pending_doc_line.unwrap_or(ln),
                                ln,
                                end_ln,
                                false,
                            );
                        }
                    }
                }
                pending_doc = None;
                pending_doc_line = None;
                i += 1;
            }
            TKind::Ident => {
                let s = t.slice(ctx.src);
                let decl_line = ctx.line(t.off);
                let attr_line = pending_doc_line.unwrap_or(decl_line);

                // Skip `template <...>` prefix
                if s == b"template" && i + 1 < n && toks[i + 1].kind == TKind::LAngle {
                    let mut p = i + 2;
                    let mut ad = 1u32;
                    while p < n && ad > 0 {
                        match toks[p].kind {
                            TKind::LAngle => ad += 1,
                            TKind::RAngle => ad -= 1,
                            TKind::LBrace | TKind::Semi => break,
                            _ => {}
                        }
                        p += 1;
                    }
                    i = p;
                    continue;
                }

                // `namespace A::B { ... }`
                if s == b"namespace" && i + 1 < n && toks[i + 1].kind == TKind::Ident {
                    let mut p = i + 1;
                    let mut ns_name = toks[p].slice(ctx.src);
                    while p + 2 < n
                        && toks[p + 1].kind == TKind::Colon2
                        && toks[p + 2].kind == TKind::Ident
                    {
                        p += 2;
                        ns_name = toks[p].slice(ctx.src);
                    }
                    if p + 1 < n && toks[p + 1].kind == TKind::LBrace {
                        let cb = ctx.lex.close_of(p + 1).unwrap_or(p + 1);
                        let end_ln = ctx.line(toks[cb].off);
                        let sp = ctx.out.push_bytes(ns_name);
                        ctx.emit_sym(
                            ns_name,
                            cur_scope,
                            t.off,
                            toks[p].off + toks[p].len as u32,
                            pending_doc.take(),
                            b"",
                            SymKind::Module,
                            SYM_FLAG_EXPORTED,
                            attr_line,
                            decl_line,
                            end_ln,
                            false,
                        );
                        scopes.push(ScopeFrame {
                            close_tok: cb,
                            name: sp,
                            is_test_mod: false,
                            is_type_body: false,
                            members_exported: false,
                        });
                        i = p + 2;
                        pending_doc_line = None;
                        continue;
                    }
                }

                // `typedef ... Name;`
                if s == b"typedef" {
                    let mut semi = i + 1;
                    while semi < n && toks[semi].kind != TKind::Semi {
                        if toks[semi].kind == TKind::LBrace
                            && let Some(cb) = ctx.lex.close_of(semi)
                        {
                            semi = cb + 1;
                            continue;
                        }
                        semi += 1;
                    }
                    if semi > i + 1 && toks[semi - 1].kind == TKind::Ident {
                        let tname = toks[semi - 1].slice(ctx.src);
                        let end_ln = if semi < n { ctx.line(toks[semi].off) } else { decl_line };
                        ctx.emit_sym(
                            tname,
                            cur_scope,
                            t.off,
                            toks[semi - 1].off + toks[semi - 1].len as u32,
                            pending_doc.take(),
                            b"",
                            SymKind::TypeAlias,
                            SYM_FLAG_EXPORTED,
                            attr_line,
                            decl_line,
                            end_ln,
                            false,
                        );
                    }
                    pending_doc = None;
                    pending_doc_line = None;
                    i = (semi + 1).min(n);
                    continue;
                }

                // `class`, `struct`, `union`, `enum [class]`
                if matches!(s, b"class" | b"struct" | b"union" | b"enum") {
                    let mut p = i + 1;
                    if s == b"enum"
                        && p < n
                        && toks[p].kind == TKind::Ident
                        && matches!(toks[p].slice(ctx.src), b"class" | b"struct")
                    {
                        p += 1;
                    }
                    if p < n && toks[p].kind == TKind::Ident {
                        let cname = toks[p].slice(ctx.src);
                        let kind = match s {
                            b"class" => SymKind::Class,
                            b"struct" => SymKind::Struct,
                            b"union" => SymKind::Union,
                            _ => SymKind::Enum,
                        };
                        // Check if followed by `{` or `: Base {` (definition) vs variable type (`struct foo x;`)
                        let mut q = p + 1;
                        let q_lim = (p + 1 + 128).min(n);
                        let mut base_name: &[u8] = b"";
                        while q < q_lim
                            && !matches!(
                                toks[q].kind,
                                TKind::LBrace | TKind::Semi | TKind::LParen | TKind::Eq
                            )
                        {
                            if toks[q].kind == TKind::Colon && q + 1 < n && kind != SymKind::Enum {
                                let mut bk = q + 1;
                                while bk < n
                                    && toks[bk].kind == TKind::Ident
                                    && matches!(
                                        toks[bk].slice(ctx.src),
                                        b"public" | b"protected" | b"private" | b"virtual"
                                    )
                                {
                                    bk += 1;
                                }
                                if bk < n && toks[bk].kind == TKind::Ident {
                                    base_name = toks[bk].slice(ctx.src);
                                }
                            }
                            q += 1;
                        }
                        if q < n && toks[q].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(q).unwrap_or(q);
                            let end_ln = ctx.line(toks[cb].off);
                            let sig_end = toks[q - 1].off + toks[q - 1].len as u32;
                            if !base_name.is_empty() {
                                ctx.emit_ref(
                                    base_name,
                                    cname,
                                    u32::MAX,
                                    decl_line,
                                    RefKind::Extends,
                                    false,
                                );
                            }
                            let sp = ctx.out.push_bytes(cname);
                            ctx.emit_sym(
                                cname,
                                cur_scope,
                                t.off,
                                sig_end,
                                pending_doc.take(),
                                b"",
                                kind,
                                SYM_FLAG_EXPORTED,
                                attr_line,
                                decl_line,
                                end_ln,
                                false,
                            );
                            if matches!(kind, SymKind::Class | SymKind::Struct) {
                                scopes.push(ScopeFrame {
                                    close_tok: cb,
                                    name: sp,
                                    is_test_mod: false,
                                    is_type_body: true,
                                    members_exported: false,
                                });
                                i = q + 1;
                            } else {
                                i = cb + 1;
                            }
                            pending_doc_line = None;
                            continue;
                        }
                    }
                }

                // Function / method declaration or out-of-line `Ret Class::method(Args) { ... }`
                // Scan statement header up to `(`, `{`, `;`, or `=`
                if !matches!(
                    s,
                    b"return" | b"else" | b"public" | b"private" | b"protected" | b"using"
                ) {
                    let mut p = i;
                    let mut steps = 0usize;
                    let mut is_static_file = false;
                    let mut operator_idx: Option<usize> = None;
                    let mut paren_idx = None;
                    while p < n && steps <= 18 {
                        steps += 1;
                        match toks[p].kind {
                            TKind::Ident
                                if toks[p].slice(ctx.src) == b"static" && scopes.is_empty() =>
                            {
                                is_static_file = true;
                                p += 1;
                            }
                            TKind::Ident if toks[p].slice(ctx.src) == b"operator" => {
                                operator_idx = Some(p);
                                p += 1;
                            }
                            TKind::LAngle if operator_idx.is_none() => {
                                let mut ad = 1u32;
                                p += 1;
                                let p_lim = (p + 128).min(n);
                                while p < p_lim && ad > 0 {
                                    match toks[p].kind {
                                        TKind::LAngle => ad += 1,
                                        TKind::RAngle => ad -= 1,
                                        TKind::LBrace | TKind::Semi => break,
                                        _ => {}
                                    }
                                    p += 1;
                                }
                                if ad != 0 {
                                    break;
                                }
                            }
                            TKind::LParen if operator_idx.is_some() => {
                                // Handle `operator()(Args)` vs `operator=(Args)` / `operator<<(Args)`
                                if Some(p) == operator_idx.map(|o| o + 1)
                                    && ctx.lex.close_of(p) == Some(p + 1)
                                    && toks.get(p + 2).map(|t| t.kind) == Some(TKind::LParen)
                                {
                                    paren_idx = Some(p + 2);
                                } else {
                                    paren_idx = Some(p);
                                }
                                break;
                            }
                            TKind::LParen if p > i && toks[p - 1].kind == TKind::Ident => {
                                paren_idx = Some(p);
                                break;
                            }
                            TKind::Eq if operator_idx.is_some() => {
                                p += 1;
                            }
                            TKind::LBrace | TKind::Semi | TKind::Eq => break,
                            _ => p += 1,
                        }
                    }
                    if paren_idx.is_none() && p < n && toks[p].kind == TKind::Eq {
                        // Variable / field / alias initializer (`const int x = a << b << c;`):
                        // scan RHS calls once and advance straight past `;` in O(N) total!
                        let mut fe = p + 1;
                        while fe < n && !matches!(toks[fe].kind, TKind::Semi | TKind::RBrace) {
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
                        scan_body_calls(ctx, u32::MAX, p, fe, false, &mut locals);
                        pending_doc = None;
                        pending_doc_line = None;
                        i = if fe < n && toks[fe].kind == TKind::Semi {
                            fe + 1
                        } else {
                            fe.max(i + 1)
                        };
                        continue;
                    }
                    if let Some(op) = paren_idx
                        && let Some(cp) = ctx.lex.close_of(op)
                    {
                        let name_tok = operator_idx.unwrap_or(op - 1);
                        let fname = toks[name_tok].slice(ctx.src);
                        if (operator_idx.is_some() || !is_non_call_keyword(ctx.lang, fname))
                            && (op >= i + 2
                                || scopes.last().is_some_and(|sc| {
                                    sc.is_type_body && ctx.out.bytes_at(sc.name) == fname
                                }))
                        {
                            // Optional `Class::method` or `Class<T>::method` qualifier
                            let fscope =
                                if name_tok >= 2 && toks[name_tok - 1].kind == TKind::Colon2 {
                                    let mut qp = name_tok - 1;
                                    if qp >= 1 && toks[qp - 1].kind == TKind::RAngle {
                                        let mut ad = 1u32;
                                        qp -= 1;
                                        while qp > i && ad > 0 {
                                            qp -= 1;
                                            match toks[qp].kind {
                                                TKind::RAngle => ad += 1,
                                                TKind::LAngle => ad -= 1,
                                                _ => {}
                                            }
                                        }
                                    }
                                    if qp >= 1 && toks[qp - 1].kind == TKind::Ident {
                                        ctx.out.push_bytes(toks[qp - 1].slice(ctx.src))
                                    } else {
                                        cur_scope
                                    }
                                } else {
                                    cur_scope
                                };
                            let mut after = cp + 1;
                            let qual_deadline = (cp + 1 + 256).min(n);
                            // Skip C++ qualifiers (`const`, `noexcept(expr)`, `override`, `final`),
                            // trailing return types (`-> RetType`), and `= 0` / `= default` / `= delete`!
                            loop {
                                if after >= qual_deadline {
                                    break;
                                }
                                if toks[after].kind == TKind::Ident
                                    && matches!(
                                        toks[after].slice(ctx.src),
                                        b"const"
                                            | b"noexcept"
                                            | b"override"
                                            | b"final"
                                            | b"volatile"
                                            | b"requires"
                                            | b"__attribute__"
                                            | b"__attribute"
                                            | b"__declspec"
                                            | b"__asm__"
                                            | b"__asm"
                                    )
                                {
                                    after += 1;
                                    if after < n
                                        && toks[after].kind == TKind::LParen
                                        && let Some(ncp) = ctx.lex.close_of(after)
                                    {
                                        after = ncp + 1;
                                    }
                                    continue;
                                }
                                if toks[after].kind == TKind::Arrow {
                                    after += 1;
                                    let tr_lim = (after + 256).min(n);
                                    while after < tr_lim
                                        && !matches!(
                                            toks[after].kind,
                                            TKind::LBrace | TKind::Semi | TKind::Eq
                                        )
                                    {
                                        if toks[after].kind == TKind::LParen
                                            && let Some(rcp) = ctx.lex.close_of(after)
                                        {
                                            after = rcp + 1;
                                            continue;
                                        }
                                        after += 1;
                                    }
                                    continue;
                                }
                                if toks[after].kind == TKind::Eq {
                                    // `= 0;` pure virtual or `= default;` / `= delete;`
                                    let rhs_ok = after + 2 <= n
                                        && (toks[after + 1].kind == TKind::Other
                                            || (toks[after + 1].kind == TKind::Ident
                                                && matches!(
                                                    toks[after + 1].slice(ctx.src),
                                                    b"default" | b"delete"
                                                )));
                                    if rhs_ok
                                        && after + 2 < n
                                        && toks[after + 2].kind == TKind::Semi
                                    {
                                        after += 2;
                                    }
                                }
                                break;
                            }
                            // Constructor `: member(x)` initializer list
                            if after < n && toks[after].kind == TKind::Colon {
                                let il_lim = (after + 256).min(n);
                                while after < il_lim
                                    && !matches!(toks[after].kind, TKind::LBrace | TKind::Semi)
                                {
                                    if toks[after].kind == TKind::LParen
                                        && let Some(icp) = ctx.lex.close_of(after)
                                    {
                                        after = icp + 1;
                                        continue;
                                    }
                                    after += 1;
                                }
                            }
                            if after < n && matches!(toks[after].kind, TKind::LBrace | TKind::Semi)
                            {
                                let is_proto = toks[after].kind == TKind::Semi;
                                let sig_end = toks[after - 1].off + toks[after - 1].len as u32;
                                let fn_decl_ln = ctx.line(toks[op - 1].off);
                                let mut flags = if !is_static_file { SYM_FLAG_EXPORTED } else { 0 };
                                if is_proto {
                                    flags |= SYM_FLAG_PROTOTYPE;
                                }
                                let (end_ln, body) = if !is_proto {
                                    let cb = ctx.lex.close_of(after).unwrap_or(after);
                                    (ctx.line(toks[cb].off), Some((after, cb)))
                                } else {
                                    (fn_decl_ln, None)
                                };
                                let sym_id = ctx.emit_sym(
                                    fname,
                                    fscope,
                                    t.off,
                                    sig_end,
                                    pending_doc.take(),
                                    b"",
                                    if fscope.len > 0 {
                                        SymKind::Method
                                    } else {
                                        SymKind::Function
                                    },
                                    flags,
                                    pending_doc_line.unwrap_or(fn_decl_ln),
                                    fn_decl_ln,
                                    end_ln,
                                    false,
                                );
                                if let Some((ob, cb)) = body {
                                    locals.clear();
                                    collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                                    scan_body_calls(ctx, sym_id, ob, cb, false, &mut locals);
                                    i = cb + 1;
                                } else {
                                    i = after + 1;
                                }
                                pending_doc = None;
                                pending_doc_line = None;
                                continue;
                            }
                            pending_doc = None;
                            pending_doc_line = None;
                            i = after.max(op + 1);
                            continue;
                        }
                    }
                }
                pending_doc = None;
                pending_doc_line = None;
                i += 1;
            }
            _ => {
                if t.kind != TKind::Star {
                    pending_doc = None;
                    pending_doc_line = None;
                }
                i += 1;
            }
        }
    }
}
