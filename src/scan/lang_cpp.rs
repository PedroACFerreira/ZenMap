//! Structural declaration, preprocessor, class/namespace, and shadowed-scope call extractor for C and C++.

use crate::{
    model::{
        ExtractedImport, ExtractedSym, RefKind, SYM_FLAG_EXPORTED, Span32, SymKind,
        truncate_utf8_bytes,
    },
    scan::{
        PendingMeta,
        lang_brace::{
            ExtractCtx, LocalSet, ScopeFrame, ScopeStack, emit_brace_enum_variants,
            is_non_call_keyword, scan_body_calls,
        },
        lex::TKind,
        skip_angles, skip_to_semi,
    },
};

pub(in crate::scan) fn extract_c_cpp(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut scopes = ScopeStack::new();
    let mut meta = PendingMeta::default();
    let mut locals = LocalSet::new();
    let mut i = 0usize;
    let mut cpp_type_syms: Vec<(usize, u32)> = Vec::new();

    while i < n {
        while scopes.last().is_some_and(|s| i >= s.close_tok) {
            scopes.pop();
        }
        while cpp_type_syms.last().is_some_and(|&(ct, _)| i >= ct) {
            cpp_type_syms.pop();
        }
        let cur_scope = scopes.last().map(|s| s.name).unwrap_or_default();
        let cur_type_sym = cpp_type_syms.last().map_or(u32::MAX, |&(_, sid)| sid);
        let t = toks[i];

        match t.kind {
            TKind::Doc => {
                let ln = ctx.line(t.off);
                meta.note_doc(t, ln);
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
                        ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
                    }
                } else if let Some(def) = rest.strip_prefix(b"define") {
                    let def = def.trim_ascii_start();
                    let name_len =
                        def.iter().take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_').count();
                    if name_len > 0 {
                        let mname = &def[..name_len];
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
                                meta.doc,
                                Span32::default(),
                                SymKind::Macro,
                                SYM_FLAG_EXPORTED,
                                meta.attr_or(ln),
                                ln,
                                end_ln,
                                false,
                            );
                        }
                    }
                }
                meta.clear();
                i += 1;
            }
            TKind::Ident | TKind::Other
                if t.kind == TKind::Ident
                    || (t.slice(ctx.src) == b"~"
                        && i + 2 < n
                        && toks[i + 1].kind == TKind::Ident
                        && toks[i + 2].kind == TKind::LParen
                        && scopes.last().is_some_and(|sc| sc.is_type_body)) =>
            {
                let s = t.slice(ctx.src);
                let decl_line = ctx.line(t.off);
                let attr_line = meta.attr_or(decl_line);

                if s == b"template" && i + 1 < n && toks[i + 1].kind == TKind::LAngle {
                    i = skip_angles(toks, i + 1, n);
                    continue;
                }

                let ns_kw = if s == b"inline"
                    && i + 2 < n
                    && toks[i + 1].kind == TKind::Ident
                    && toks[i + 1].slice(ctx.src) == b"namespace"
                {
                    Some(i + 1)
                } else if s == b"namespace" {
                    Some(i)
                } else {
                    None
                };
                if let Some(nki) = ns_kw
                    && nki + 1 < n
                    && toks[nki + 1].kind == TKind::Ident
                {
                    let mut p = nki + 1;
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
                            meta.doc,
                            Span32::default(),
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
                        meta.clear();
                        i = p + 2;
                        continue;
                    }
                }

                if s == b"concept"
                    && i + 2 < n
                    && toks[i + 1].kind == TKind::Ident
                    && toks[i + 2].kind == TKind::Eq
                {
                    let cname = toks[i + 1].slice(ctx.src);
                    let semi = skip_to_semi(ctx.lex, i + 3, n);
                    let end_ln = if semi < n { ctx.line(toks[semi].off) } else { decl_line };
                    ctx.emit_sym(
                        cname,
                        cur_scope,
                        t.off,
                        toks[i + 1].off + toks[i + 1].len as u32,
                        meta.doc,
                        Span32::default(),
                        SymKind::Interface,
                        SYM_FLAG_EXPORTED,
                        attr_line,
                        decl_line,
                        end_ln,
                        false,
                    );
                    meta.clear();
                    i = (semi + 1).min(n);
                    continue;
                }

                if s == b"typedef" {
                    let semi = skip_to_semi(ctx.lex, i + 1, n);
                    let end_ln = if semi < n { ctx.line(toks[semi].off) } else { decl_line };
                    let mut handled_td = false;
                    // 1. `typedef struct|union|enum [Tag] { ... } Alias;`
                    if i + 2 < semi
                        && toks[i + 1].kind == TKind::Ident
                        && matches!(toks[i + 1].slice(ctx.src), b"struct" | b"union" | b"enum")
                        && let Some(lb) = (i + 2..semi).find(|&k| toks[k].kind == TKind::LBrace)
                        && let Some(cb) = ctx.lex.close_of(lb)
                        && cb < semi
                    {
                        let kw_td = toks[i + 1].slice(ctx.src);
                        let td_kind =
                            if kw_td == b"enum" { SymKind::Enum } else { SymKind::Struct };
                        let tag_opt = (lb == i + 3 && toks[i + 2].kind == TKind::Ident)
                            .then(|| toks[i + 2].slice(ctx.src));
                        let alias_tok = (cb + 1..semi).find(|&k| toks[k].kind == TKind::Ident);
                        if let Some(ai) = alias_tok {
                            let aname = toks[ai].slice(ctx.src);
                            let mut sig_b = Vec::with_capacity(32 + aname.len());
                            sig_b.extend_from_slice(b"typedef ");
                            sig_b.extend_from_slice(kw_td);
                            if let Some(tg) = tag_opt {
                                sig_b.push(b' ');
                                sig_b.extend_from_slice(tg);
                            }
                            sig_b.extend_from_slice(b" { ... } ");
                            sig_b.extend_from_slice(aname);
                            let name_sp = ctx.out.push_bytes(aname);
                            let sig_sp = ctx.out.push_bytes(&sig_b);
                            let doc_sp = if meta.doc.len > 0 {
                                let d_end = (meta.doc.off as usize + meta.doc.len as usize)
                                    .min(ctx.src.len());
                                ctx.out.push_bytes(truncate_utf8_bytes(
                                    &ctx.src[meta.doc.off as usize..d_end],
                                    160,
                                ))
                            } else {
                                Span32::default()
                            };
                            let td_sym_id = ctx.out.syms.len() as u32;
                            ctx.out.syms.push(ExtractedSym {
                                name: name_sp,
                                scope: cur_scope,
                                sig: sig_sp,
                                doc: doc_sp,
                                route: Span32::default(),
                                kind: td_kind,
                                flags: SYM_FLAG_EXPORTED,
                                attr_start_line: attr_line.min(decl_line),
                                decl_line,
                                end_line: end_ln.max(decl_line),
                            });
                            if td_kind != SymKind::Enum {
                                ctx.emit_pascal_type_refs(
                                    lb + 1,
                                    cb,
                                    td_sym_id,
                                    aname,
                                    false,
                                    false,
                                );
                            }
                            if let Some(tg) = tag_opt
                                && tg != aname
                            {
                                ctx.emit_sym(
                                    tg,
                                    cur_scope,
                                    toks[i + 1].off,
                                    toks[i + 2].off + toks[i + 2].len as u32,
                                    Span32::default(),
                                    Span32::default(),
                                    td_kind,
                                    SYM_FLAG_EXPORTED,
                                    attr_line,
                                    decl_line,
                                    end_ln,
                                    false,
                                );
                            }
                            if td_kind == SymKind::Enum {
                                emit_brace_enum_variants(
                                    ctx,
                                    name_sp,
                                    lb,
                                    cb,
                                    false,
                                    SYM_FLAG_EXPORTED,
                                    false,
                                );
                            }
                            handled_td = true;
                        }
                    }
                    // 2. Function pointer `typedef Ret (*FnPtr)(Args);`
                    if !handled_td {
                        for k in i + 1..semi {
                            if toks[k].kind == TKind::LParen
                                && let Some(cp) = ctx.lex.close_of(k)
                                && cp + 1 < semi
                                && toks[cp + 1].kind == TKind::LParen
                                && let Some(star_p) =
                                    (k + 1..cp).find(|&x| toks[x].kind == TKind::Star)
                                && let Some(id_p) =
                                    (star_p + 1..cp).rfind(|&x| toks[x].kind == TKind::Ident)
                            {
                                let fn_ptr_name = toks[id_p].slice(ctx.src);
                                ctx.emit_sym(
                                    fn_ptr_name,
                                    cur_scope,
                                    t.off,
                                    toks[semi - 1].off + toks[semi - 1].len as u32,
                                    meta.doc,
                                    Span32::default(),
                                    SymKind::TypeAlias,
                                    SYM_FLAG_EXPORTED,
                                    attr_line,
                                    decl_line,
                                    end_ln,
                                    false,
                                );
                                handled_td = true;
                                break;
                            }
                        }
                    }
                    // 3. Standard & array typedefs: `typedef Old New;` / `typedef T Arr[N][M];`
                    if !handled_td && semi > i + 1 {
                        let mut np = semi - 1;
                        while np > i + 1 && toks[np].kind == TKind::RBrack {
                            if let Some(ob) =
                                (i + 1..np).rfind(|&x| ctx.lex.close_of(x) == Some(np))
                            {
                                if ob == 0 {
                                    break;
                                }
                                np = ob - 1;
                            } else {
                                break;
                            }
                        }
                        if np > i + 1 && toks[np].kind == TKind::Ident {
                            let tname = toks[np].slice(ctx.src);
                            let ta_id = ctx.emit_sym(
                                tname,
                                cur_scope,
                                t.off,
                                toks[semi - 1].off + toks[semi - 1].len as u32,
                                meta.doc,
                                Span32::default(),
                                SymKind::TypeAlias,
                                SYM_FLAG_EXPORTED,
                                attr_line,
                                decl_line,
                                end_ln,
                                false,
                            );
                            ctx.emit_pascal_type_refs(i + 1, np, ta_id, tname, false, false);
                        }
                    }
                    meta.clear();
                    i = (semi + 1).min(n);
                    continue;
                }

                if s == b"using" {
                    let semi = skip_to_semi(ctx.lex, i + 1, n);
                    if i + 2 < semi
                        && toks[i + 1].kind == TKind::Ident
                        && toks[i + 1].slice(ctx.src) != b"namespace"
                    {
                        let mut eq_p = i + 2;
                        while eq_p < semi
                            && toks[eq_p].kind == TKind::LBrack
                            && let Some(cb) = ctx.lex.close_of(eq_p)
                        {
                            eq_p = cb + 1;
                        }
                        if eq_p < semi && toks[eq_p].kind == TKind::Eq {
                            let tname = toks[i + 1].slice(ctx.src);
                            let sig_last = semi.saturating_sub(1).max(i + 1);
                            let sig_end = toks[sig_last].off + toks[sig_last].len as u32;
                            let end_ln = if semi < n {
                                ctx.line(toks[semi].off).max(decl_line)
                            } else {
                                decl_line
                            };
                            let ta_id = ctx.emit_sym(
                                tname,
                                cur_scope,
                                t.off,
                                sig_end,
                                meta.doc,
                                Span32::default(),
                                SymKind::TypeAlias,
                                SYM_FLAG_EXPORTED,
                                attr_line,
                                decl_line,
                                end_ln,
                                false,
                            );
                            ctx.emit_pascal_type_refs(eq_p + 1, semi, ta_id, tname, false, false);
                        }
                    }
                    meta.clear();
                    i = (semi + 1).min(n);
                    continue;
                }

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
                        let mut q = p + 1;
                        let q_lim = (p + 129).min(n);
                        let mut bases: [&[u8]; 16] = [b""; 16];
                        let mut base_cnt = 0usize;
                        while q < q_lim
                            && !matches!(
                                toks[q].kind,
                                TKind::LBrace | TKind::Semi | TKind::LParen | TKind::Eq
                            )
                        {
                            if toks[q].kind == TKind::LAngle {
                                q = skip_angles(toks, q, q_lim);
                                continue;
                            }
                            if toks[q].kind == TKind::Colon && q + 1 < n && kind != SymKind::Enum {
                                q += 1;
                                while q < q_lim
                                    && !matches!(
                                        toks[q].kind,
                                        TKind::LBrace | TKind::Semi | TKind::Eq
                                    )
                                {
                                    let mut cur_base: &[u8] = b"";
                                    while q < q_lim
                                        && !matches!(
                                            toks[q].kind,
                                            TKind::Comma | TKind::LBrace | TKind::Semi | TKind::Eq
                                        )
                                    {
                                        if toks[q].kind == TKind::LAngle {
                                            q = skip_angles(toks, q, q_lim);
                                            continue;
                                        }
                                        if toks[q].kind == TKind::LParen
                                            && let Some(cp) = ctx.lex.close_of(q)
                                        {
                                            q = cp + 1;
                                            continue;
                                        }
                                        if toks[q].kind == TKind::Ident {
                                            let w = toks[q].slice(ctx.src);
                                            if !matches!(
                                                w,
                                                b"public" | b"protected" | b"private" | b"virtual"
                                            ) {
                                                cur_base = w;
                                            }
                                        }
                                        q += 1;
                                    }
                                    if !cur_base.is_empty() && base_cnt < bases.len() {
                                        bases[base_cnt] = cur_base;
                                        base_cnt += 1;
                                    }
                                    if q < q_lim && toks[q].kind == TKind::Comma {
                                        q += 1;
                                    }
                                }
                                break;
                            }
                            q += 1;
                        }
                        if q < n && toks[q].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(q).unwrap_or(q);
                            let end_ln = ctx.line(toks[cb].off);
                            let sig_end = toks[q - 1].off + toks[q - 1].len as u32;
                            for &base_name in &bases[..base_cnt] {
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
                            let cls_sym_id = ctx.emit_sym(
                                cname,
                                cur_scope,
                                t.off,
                                sig_end,
                                meta.doc,
                                Span32::default(),
                                kind,
                                SYM_FLAG_EXPORTED,
                                attr_line,
                                decl_line,
                                end_ln,
                                false,
                            );
                            if matches!(kind, SymKind::Class | SymKind::Struct | SymKind::Union) {
                                scopes.push(ScopeFrame {
                                    close_tok: cb,
                                    name: sp,
                                    is_test_mod: false,
                                    is_type_body: true,
                                    members_exported: false,
                                });
                                cpp_type_syms.push((cb, cls_sym_id));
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
                                }
                                i = cb + 1;
                            }
                            meta.clear();
                            continue;
                        }
                    }
                }

                if !matches!(s, b"return" | b"else" | b"public" | b"private" | b"protected") {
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
                                let lim = (p + 129).min(n);
                                p = skip_angles(toks, p, lim);
                                if p == lim {
                                    break;
                                }
                            }
                            TKind::LParen if operator_idx.is_some() => {
                                paren_idx = Some(
                                    if Some(p) == operator_idx.map(|o| o + 1)
                                        && ctx.lex.close_of(p) == Some(p + 1)
                                        && toks.get(p + 2).map(|t| t.kind) == Some(TKind::LParen)
                                    {
                                        p + 2
                                    } else {
                                        p
                                    },
                                );
                                break;
                            }
                            TKind::LParen if p > i && toks[p - 1].kind == TKind::Ident => {
                                paren_idx = Some(p);
                                break;
                            }
                            TKind::Eq if operator_idx.is_some() => p += 1,
                            TKind::LBrace | TKind::Semi | TKind::Eq => break,
                            _ => p += 1,
                        }
                    }
                    if paren_idx.is_none()
                        && p < n
                        && matches!(toks[p].kind, TKind::Eq | TKind::Semi)
                    {
                        let bound = scopes.last().map_or(n, |sc| sc.close_tok);
                        if cur_type_sym != u32::MAX && p > i {
                            let mut sc_tmp = [0u8; 128];
                            let sc_sl = {
                                let cb = ctx.out.bytes_at(cur_scope);
                                let l = cb.len().min(sc_tmp.len());
                                sc_tmp[..l].copy_from_slice(&cb[..l]);
                                l
                            };
                            ctx.emit_pascal_type_refs(
                                i,
                                p,
                                cur_type_sym,
                                &sc_tmp[..sc_sl],
                                false,
                                false,
                            );
                        }
                        if toks[p].kind == TKind::Eq {
                            let fe = skip_to_semi(ctx.lex, p + 1, bound);
                            locals.clear();
                            scan_body_calls(ctx, cur_type_sym, p, fe, false, &mut locals);
                            meta.clear();
                            i = if fe < n && toks[fe].kind == TKind::Semi {
                                fe + 1
                            } else {
                                fe.max(i + 1)
                            };
                        } else {
                            meta.clear();
                            i = p + 1;
                        }
                        continue;
                    }
                    if let Some(op) = paren_idx
                        && let Some(cp) = ctx.lex.close_of(op)
                    {
                        let name_tok = operator_idx.unwrap_or(op - 1);
                        let is_dtor = operator_idx.is_none()
                            && op > i
                            && op >= 2
                            && toks[op - 2].kind == TKind::Other
                            && toks[op - 2].slice(ctx.src) == b"~";
                        let base_fname = toks[name_tok].slice(ctx.src);
                        let mut dtor_buf = [0u8; 260];
                        let fname: &[u8] = if is_dtor {
                            dtor_buf[0] = b'~';
                            let clen = base_fname.len().min(dtor_buf.len() - 1);
                            dtor_buf[1..1 + clen].copy_from_slice(&base_fname[..clen]);
                            &dtor_buf[..1 + clen]
                        } else {
                            base_fname
                        };
                        if (operator_idx.is_some()
                            || is_dtor
                            || !is_non_call_keyword(ctx.lang, base_fname))
                            && (op >= i + 2
                                || is_dtor
                                || scopes.last().is_some_and(|sc| {
                                    sc.is_type_body && ctx.out.bytes_at(sc.name) == base_fname
                                }))
                        {
                            let qual_anchor = if is_dtor { op - 2 } else { name_tok };
                            let fscope = if qual_anchor >= 2
                                && toks[qual_anchor - 1].kind == TKind::Colon2
                            {
                                let mut qp = qual_anchor - 1;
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
                            while after < qual_deadline {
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
                            if after < n && toks[after].kind == TKind::Colon {
                                let il_lim = (after + 256).min(n);
                                while after < il_lim && toks[after].kind != TKind::Semi {
                                    if toks[after].kind == TKind::LParen
                                        && let Some(icp) = ctx.lex.close_of(after)
                                    {
                                        after = icp + 1;
                                        continue;
                                    }
                                    if toks[after].kind == TKind::LBrace {
                                        if let Some(icb) = ctx.lex.close_of(after)
                                            && matches!(
                                                toks.get(icb + 1).map(|t| t.kind),
                                                Some(TKind::Comma | TKind::LBrace)
                                            )
                                        {
                                            after = icb + 1;
                                            continue;
                                        }
                                        break;
                                    }
                                    after += 1;
                                }
                            }
                            if after < n && matches!(toks[after].kind, TKind::LBrace | TKind::Semi)
                            {
                                let sig_end = toks[after - 1].off + toks[after - 1].len as u32;
                                let fn_decl_ln = ctx.line(toks[qual_anchor].off);
                                let fn_attr_ln = meta.attr_or(fn_decl_ln);
                                i = ctx.emit_callable(
                                    fname,
                                    fscope,
                                    t.off,
                                    sig_end,
                                    &mut meta,
                                    if fscope.len > 0 {
                                        SymKind::Method
                                    } else {
                                        SymKind::Function
                                    },
                                    if !is_static_file { SYM_FLAG_EXPORTED } else { 0 },
                                    fn_attr_ln,
                                    fn_decl_ln,
                                    fn_decl_ln,
                                    after,
                                    Some((op, cp)),
                                    false,
                                    &mut locals,
                                );
                                continue;
                            }
                            meta.clear();
                            i = after.max(op + 1);
                            continue;
                        }
                    }
                }
                meta.clear();
                i += 1;
            }
            _ => {
                if t.kind != TKind::Star {
                    meta.clear();
                }
                i += 1;
            }
        }
    }
}
