//! Structural declaration, import, and shadowed-scope call extractors for Rust, Go, and C/C++,
//! plus shared body reference extraction used across all brace-scoped languages.

use crate::{
    auth::fnv1a_64,
    model::{
        ExtractedImport, ExtractedRef, ExtractedSym, IMP_FLAG_REEXPORT, IMP_FLAG_WILDCARD, Lang,
        ParsedUnit, REF_FLAG_QUALIFIED, REF_FLAG_STATIC_PATH, REF_FLAG_TEST, RefKind,
        SYM_FLAG_ASYNC, SYM_FLAG_EXPORTED, SYM_FLAG_MOCK, SYM_FLAG_PROTOTYPE, SYM_FLAG_REEXPORT,
        SYM_FLAG_TEST, Span32, SymKind, is_mock_name_or_path, truncate_utf8_bytes,
    },
    scan::{
        clean_doc_summary, lang_ts_jvm,
        lex::{LexScratch, TKind, TOK_FLAG_FAT_ARROW, TOK_FLAG_RAW_IDENT, Tok},
        normalize_sig_bytes,
    },
    simd::line_for_offset,
};

#[derive(Clone, Copy, Default)]
pub(crate) struct ScopeFrame {
    pub close_tok: usize,
    pub name: Span32,
    pub is_test_mod: bool,
    pub is_type_body: bool,
    pub members_exported: bool,
}

/// Zero-heap-allocation stack for `<= 8` nested scopes (spilling to heap only on deeper nesting).
pub(crate) struct ScopeStack {
    inline: [ScopeFrame; 8],
    inline_len: u8,
    spilled: bool,
    spill: Vec<ScopeFrame>,
}

impl ScopeStack {
    #[inline]
    pub fn new() -> Self {
        Self {
            inline: [ScopeFrame::default(); 8],
            inline_len: 0,
            spilled: false,
            spill: Vec::new(),
        }
    }

    #[inline]
    pub fn push(&mut self, frame: ScopeFrame) {
        if self.spilled {
            self.spill.push(frame);
        } else if (self.inline_len as usize) < self.inline.len() {
            self.inline[self.inline_len as usize] = frame;
            self.inline_len += 1;
        } else {
            self.spill.reserve(16);
            self.spill.extend_from_slice(&self.inline);
            self.spill.push(frame);
            self.spilled = true;
        }
    }

    #[inline]
    pub fn pop(&mut self) -> Option<ScopeFrame> {
        if self.spilled {
            let out = self.spill.pop();
            if self.spill.is_empty() {
                self.spilled = false;
                self.inline_len = 0;
            }
            out
        } else if self.inline_len > 0 {
            self.inline_len -= 1;
            Some(self.inline[self.inline_len as usize])
        } else {
            None
        }
    }
}

impl std::ops::Deref for ScopeStack {
    type Target = [ScopeFrame];
    #[inline]
    fn deref(&self) -> &[ScopeFrame] {
        if self.spilled { &self.spill } else { &self.inline[..self.inline_len as usize] }
    }
}

pub(crate) struct ExtractCtx<'a> {
    pub src: &'a [u8],
    pub lang: Lang,
    pub rel_slash: &'a str,
    pub lex: &'a LexScratch,
    pub line_offs: &'a [u32],
    pub out: &'a mut ParsedUnit,
    pub sig_buf: &'a mut Vec<u8>,
    pub doc_buf: &'a mut Vec<u8>,
    pub line_hint: usize,
}

impl<'a> ExtractCtx<'a> {
    #[inline]
    pub fn line(&mut self, byte_off: u32) -> u32 {
        line_for_offset(self.line_offs, byte_off, &mut self.line_hint)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_sym(
        &mut self,
        name_b: &[u8],
        scope: Span32,
        sig_start_off: u32,
        sig_end_off: u32,
        doc_tok: Option<Tok>,
        route_b: &[u8],
        kind: SymKind,
        mut flags: u8,
        attr_start_line: u32,
        decl_line: u32,
        end_line: u32,
        in_test_scope: bool,
    ) -> u32 {
        if name_b.is_empty() {
            return u32::MAX;
        }
        let name_b = truncate_utf8_bytes(name_b, 512);
        let name_str = std::str::from_utf8(name_b).unwrap_or("");
        if self.out.is_test_file || in_test_scope {
            flags |= SYM_FLAG_TEST;
        }
        if is_mock_name_or_path(name_str, self.rel_slash) {
            flags |= SYM_FLAG_MOCK;
        }
        let name = self.out.push_bytes(name_b);
        let s0 = (sig_start_off as usize).min(self.src.len());
        let s1 = (sig_end_off as usize).clamp(s0, self.src.len());
        normalize_sig_bytes(&self.src[s0..s1], 180, self.sig_buf);
        let sig = self.out.push_bytes(self.sig_buf);
        let doc = if let Some(dt) = doc_tok {
            clean_doc_summary(dt.slice(self.src), self.doc_buf);
            self.out.push_bytes(self.doc_buf)
        } else {
            Span32::default()
        };
        let route = if route_b.is_empty() {
            Span32::default()
        } else if route_b.iter().any(|&b| b < 0x20 || b == 0x7f) {
            let clean_r: Vec<u8> =
                route_b.iter().copied().filter(|&b| b >= 0x20 && b != 0x7f).collect();
            self.out.push_bytes(truncate_utf8_bytes(&clean_r, 96))
        } else {
            self.out.push_bytes(truncate_utf8_bytes(route_b, 96))
        };
        let id = self.out.syms.len() as u32;
        self.out.syms.push(ExtractedSym {
            name,
            scope,
            sig,
            doc,
            route,
            kind,
            flags,
            attr_start_line: attr_start_line.min(decl_line),
            decl_line,
            end_line: end_line.max(decl_line),
        });
        id
    }

    #[inline]
    pub fn emit_ref(
        &mut self,
        name_b: &[u8],
        qual_b: &[u8],
        enclosing_sym: u32,
        line: u32,
        kind: RefKind,
        in_test: bool,
    ) {
        self.emit_ref_ex(name_b, qual_b, enclosing_sym, line, kind, in_test, 0);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_ref_ex(
        &mut self,
        name_b: &[u8],
        qual_b: &[u8],
        enclosing_sym: u32,
        line: u32,
        kind: RefKind,
        in_test: bool,
        extra_flags: u8,
    ) {
        if name_b.is_empty() {
            return;
        }
        let name_b = truncate_utf8_bytes(name_b, 512);
        let qual_b = truncate_utf8_bytes(qual_b, 512);
        // Deduplicate identical `(enclosing_sym, kind, name)` hits within the same enclosing function
        if enclosing_sym != u32::MAX
            && let Some(prev) = self.out.refs.iter().rev().take(24).find(|r| {
                r.enclosing_sym == enclosing_sym
                    && r.kind == kind
                    && self.out.bytes_at(r.name) == name_b
                    && self.out.bytes_at(r.qualifier) == qual_b
            })
        {
            let _ = prev;
            return;
        }
        let name = self.out.push_bytes(name_b);
        let qualifier = self.out.push_bytes(qual_b);
        let mut flags =
            extra_flags | if self.out.is_test_file || in_test { REF_FLAG_TEST } else { 0 };
        if !qual_b.is_empty() {
            flags |= REF_FLAG_QUALIFIED;
        }
        self.out.refs.push(ExtractedRef { name, qualifier, enclosing_sym, line, kind, flags });
    }
}

pub fn is_non_call_keyword(lang: Lang, kw: &[u8]) -> bool {
    if matches!(
        kw,
        b"if"
            | b"else"
            | b"while"
            | b"for"
            | b"switch"
            | b"match"
            | b"catch"
            | b"return"
            | b"sizeof"
            | b"alignof"
            | b"typeof"
            | b"decltype"
            | b"static_assert"
    ) {
        return true;
    }
    match lang {
        Lang::Rust => {
            matches!(kw, b"Some" | b"None" | b"Ok" | b"Err" | b"loop" | b"unsafe" | b"where")
        }
        Lang::Go => matches!(
            kw,
            b"make"
                | b"len"
                | b"cap"
                | b"append"
                | b"delete"
                | b"close"
                | b"panic"
                | b"recover"
                | b"new"
        ),
        Lang::Solidity => matches!(kw, b"require" | b"revert" | b"assert" | b"keccak256" | b"abi"),
        _ => false,
    }
}

/// Hybrid inline + hash set for shadowed local bindings: zero heap allocation on `<= 24` unique
/// locals (99.9% of functions), and strictly `O(1)` lookup + bounded `< 1 MiB` memory on pathological
/// functions with hundreds of thousands of local variables.
pub struct LocalSet {
    small: [u64; 24],
    small_len: u8,
    big: Option<std::collections::HashSet<u64>>,
    overflowed: bool,
}

impl Default for LocalSet {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalSet {
    #[inline]
    pub fn new() -> Self {
        Self { small: [0; 24], small_len: 0, big: None, overflowed: false }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.small_len = 0;
        if self.overflowed {
            if let Some(b) = &mut self.big {
                b.clear();
            }
            self.overflowed = false;
        }
    }

    #[inline]
    pub fn push(&mut self, h: u64) {
        if self.overflowed {
            if let Some(b) = &mut self.big
                && b.len() < 65_536
            {
                b.insert(h);
            }
            return;
        }
        let cur = &self.small[..self.small_len as usize];
        if cur.contains(&h) {
            return;
        }
        if (self.small_len as usize) < self.small.len() {
            self.small[self.small_len as usize] = h;
            self.small_len += 1;
        } else {
            let b = self.big.get_or_insert_with(|| std::collections::HashSet::with_capacity(64));
            b.extend(cur.iter().copied());
            b.insert(h);
            self.overflowed = true;
        }
    }

    #[inline]
    pub fn contains(&self, h: &u64) -> bool {
        if self.overflowed {
            self.big.as_ref().is_some_and(|b| b.contains(h))
        } else {
            self.small[..self.small_len as usize].contains(h)
        }
    }
}

/// Collects parameter names from `(a: T, b: U = def)` or `(T a, U b)` into `locals` so local/param
/// variable uses or local closures do not masquerade as global symbol references (never recording
/// type names after `:` or default-value expressions after `=`).
pub fn collect_param_locals(
    src: &[u8],
    toks: &[Tok],
    open_p: usize,
    close_p: usize,
    locals: &mut LocalSet,
) {
    let mut k = open_p + 1;
    let mut in_type_or_default = false;
    let mut depth = 0u32;
    let mut seg_first: Option<&[u8]> = None;
    let mut seg_last: Option<&[u8]> = None;
    let mut seg_count: u32 = 0;

    let flush_seg = |first: &mut Option<&[u8]>,
                     last: &mut Option<&[u8]>,
                     cnt: &mut u32,
                     had_colon: bool,
                     out: &mut LocalSet| {
        if !had_colon && let (Some(f), Some(l)) = (*first, *last) {
            if *cnt >= 2 {
                out.push(fnv1a_64(l));
                if f != l {
                    out.push(fnv1a_64(f));
                }
            } else {
                out.push(fnv1a_64(f));
            }
        }
        *first = None;
        *last = None;
        *cnt = 0;
    };

    let mut seg_had_colon = false;
    while k < close_p {
        match toks[k].kind {
            TKind::LParen | TKind::LBrack | TKind::LBrace | TKind::LAngle => {
                depth += 1;
            }
            TKind::RParen | TKind::RBrack | TKind::RBrace | TKind::RAngle => {
                depth = depth.saturating_sub(1);
            }
            TKind::Comma if depth == 0 => {
                flush_seg(&mut seg_first, &mut seg_last, &mut seg_count, seg_had_colon, locals);
                in_type_or_default = false;
                seg_had_colon = false;
            }
            TKind::Colon if depth == 0 => {
                if let Some(pname) = seg_last {
                    locals.push(fnv1a_64(pname));
                }
                seg_first = None;
                seg_last = None;
                seg_count = 0;
                seg_had_colon = true;
                in_type_or_default = true;
            }
            TKind::Eq if depth == 0 => {
                if !seg_had_colon && let Some(pname) = seg_last {
                    locals.push(fnv1a_64(pname));
                    seg_first = None;
                    seg_last = None;
                    seg_count = 0;
                    seg_had_colon = true;
                }
                in_type_or_default = true;
            }
            TKind::Ident if depth == 0 && !in_type_or_default => {
                let s = toks[k].slice(src);
                if !matches!(
                    s,
                    b"self"
                        | b"this"
                        | b"mut"
                        | b"ref"
                        | b"const"
                        | b"final"
                        | b"var"
                        | b"in"
                        | b"out"
                ) {
                    if seg_first.is_none() {
                        seg_first = Some(s);
                    }
                    seg_last = Some(s);
                    seg_count += 1;
                }
            }
            _ => {}
        }
        k += 1;
    }
    flush_seg(&mut seg_first, &mut seg_last, &mut seg_count, seg_had_colon, locals);
}

/// Scans a function/method `{ ... }` body `[open_brace + 1 .. close_brace]` for real call sites,
/// macro invocations, `new Class()` instantiations, and filters out shadowed local bindings.
pub(crate) fn scan_body_calls(
    ctx: &mut ExtractCtx<'_>,
    enclosing_sym: u32,
    open_brace: usize,
    close_brace: usize,
    in_test: bool,
    locals: &mut LocalSet,
) {
    scan_stmt_calls(ctx, enclosing_sym, open_brace + 1, close_brace, in_test, locals);
}

/// Scans an arbitrary token slice `[start_tok .. end_tok]` (inclusive of `start_tok`) for call sites.
pub(crate) fn scan_stmt_calls(
    ctx: &mut ExtractCtx<'_>,
    enclosing_sym: u32,
    start_tok: usize,
    end_tok: usize,
    in_test: bool,
    locals: &mut LocalSet,
) {
    let toks = &ctx.lex.toks;
    let mut i = start_tok;
    let end = end_tok.min(toks.len());
    while i < end {
        let t = toks[i];
        if t.kind == TKind::Ident {
            let ident = t.slice(ctx.src);
            // Track local variable declarations (`let x`, `let mut x`, `const x =`, `var x =`)
            // Note: in C/C++, `const Foo* p` has a type after `const`, not the binding name!
            if matches!(ident, b"let" | b"var")
                || (ident == b"const" && !matches!(ctx.lang, Lang::C | Lang::Cpp))
            {
                let mut v = i + 1;
                if v < end && toks[v].kind == TKind::Ident && toks[v].slice(ctx.src) == b"mut" {
                    v += 1;
                }
                if v < end && toks[v].kind == TKind::Ident {
                    locals.push(fnv1a_64(toks[v].slice(ctx.src)));
                }
                i += 1;
                continue;
            }
            // `new ClassName(...)` or `new pkg.ClassName(...)`
            if ident == b"new"
                && matches!(
                    ctx.lang,
                    Lang::TypeScript
                        | Lang::Tsx
                        | Lang::JavaScript
                        | Lang::Java
                        | Lang::Cpp
                        | Lang::Solidity
                )
            {
                let mut c = i + 1;
                let mut qual: &[u8] = b"";
                while c + 2 < end
                    && toks[c].kind == TKind::Ident
                    && matches!(toks[c + 1].kind, TKind::Dot | TKind::Colon2)
                    && toks[c + 2].kind == TKind::Ident
                {
                    qual = toks[c].slice(ctx.src);
                    c += 2;
                }
                if c < end && toks[c].kind == TKind::Ident {
                    let cname = toks[c].slice(ctx.src);
                    let ln = ctx.line(toks[c].off);
                    ctx.emit_ref(cname, qual, enclosing_sym, ln, RefKind::Call, in_test);
                    i = c + 1;
                    continue;
                }
            }
            // Direct call `foo(...)`, Rust turbofish `foo::<T>(...)`, or macro `foo!(...)`
            let mut after = i + 1;
            let mut is_macro_bang = false;
            if ctx.lang == Lang::Rust && after < end && toks[after].kind == TKind::Bang {
                is_macro_bang = true;
                after += 1;
            } else if after + 1 < end
                && toks[after].kind == TKind::Colon2
                && toks[after + 1].kind == TKind::LAngle
            {
                // Skip `::<...>` turbofish (bounded to 128 tokens)
                after += 2;
                let lim = (after + 128).min(end);
                let mut ad = 1u32;
                while after < lim && ad > 0 {
                    match toks[after].kind {
                        TKind::LAngle => ad += 1,
                        TKind::RAngle => ad -= 1,
                        TKind::Semi | TKind::LBrace | TKind::RBrace => break,
                        _ => {}
                    }
                    after += 1;
                }
            } else if matches!(
                ctx.lang,
                Lang::TypeScript | Lang::Tsx | Lang::Java | Lang::Cpp | Lang::Go
            ) && after < end
                && toks[after].kind == TKind::LAngle
            {
                // Generic call `foo<Bar>(...)` (bounded lookahead)
                let mut probe = after + 1;
                let mut ad = 1u32;
                let lim = (after + 24).min(end);
                while probe < lim && ad > 0 {
                    match toks[probe].kind {
                        TKind::LAngle => ad += 1,
                        TKind::RAngle => ad -= 1,
                        TKind::Ident
                        | TKind::Comma
                        | TKind::Dot
                        | TKind::Colon2
                        | TKind::LBrack
                        | TKind::RBrack => {}
                        _ => break,
                    }
                    probe += 1;
                }
                if ad == 0 && probe < end && toks[probe].kind == TKind::LParen {
                    after = probe;
                }
            }

            let is_call = after < end
                && (toks[after].kind == TKind::LParen
                    || (is_macro_bang
                        && matches!(toks[after].kind, TKind::LBrack | TKind::LBrace)));
            if is_call
                && ((t.flags & TOK_FLAG_RAW_IDENT) != 0 || !is_non_call_keyword(ctx.lang, ident))
            {
                // Check for member/path operator `expr.ident(`, `expr?.ident(`, `expr->ident(`, or `Qual::ident(`
                let has_member_op = i >= 2
                    && ((toks[i - 1].kind == TKind::Dot && toks[i - 2].kind != TKind::Dot)
                        || toks[i - 1].kind == TKind::Colon2
                        || (toks[i - 1].kind == TKind::Arrow
                            && (toks[i - 1].flags & TOK_FLAG_FAT_ARROW) == 0));
                let (qual, unshadowed_path, extra_ref_flags) = if has_member_op
                    && toks[i - 2].kind == TKind::Ident
                {
                    let q = toks[i - 2].slice(ctx.src);
                    let is_static_path = toks[i - 1].kind == TKind::Colon2;
                    let clean_q = if matches!(
                        q,
                        b"self" | b"this" | b"super" | b"crate" | b"std" | b"core"
                    ) {
                        b"" as &[u8]
                    } else {
                        q
                    };
                    if is_static_path && !clean_q.is_empty() && clean_q[0].is_ascii_uppercase() {
                        let q_ln = ctx.line(toks[i - 2].off);
                        ctx.emit_ref(clean_q, b"", enclosing_sym, q_ln, RefKind::TypeRef, in_test);
                    }
                    let ef = if is_static_path && !clean_q.is_empty() {
                        REF_FLAG_STATIC_PATH
                    } else {
                        0
                    };
                    (clean_q, true, ef)
                } else if has_member_op {
                    // Chained (`getClient().close()`, `arr[0].close()`) or optional-chained (`c?.close()`)
                    // member calls are NEVER shadowed by a local variable of the same name!
                    (b"" as &[u8], true, 0)
                } else {
                    (b"" as &[u8], false, 0)
                };
                // Filter shadowed local variables on bare unqualified calls (`cb(...)`)
                let shadowed =
                    !unshadowed_path && qual.is_empty() && locals.contains(&fnv1a_64(ident));
                if !shadowed
                    && !(is_macro_bang
                        && matches!(
                            ident,
                            b"println"
                                | b"eprintln"
                                | b"print"
                                | b"format"
                                | b"vec"
                                | b"write"
                                | b"writeln"
                                | b"assert"
                                | b"assert_eq"
                                | b"assert_ne"
                                | b"debug_assert"
                                | b"matches"
                                | b"cfg"
                                | b"include_str"
                                | b"include_bytes"
                                | b"env"
                        ))
                {
                    let ln = ctx.line(t.off);
                    ctx.emit_ref_ex(
                        ident,
                        qual,
                        enclosing_sym,
                        ln,
                        RefKind::Call,
                        in_test,
                        extra_ref_flags,
                    );
                }
            }
        }
        i += 1;
    }
}

pub fn extract_brace_lang(
    src: &[u8],
    lang: Lang,
    rel_slash: &str,
    scratch: &mut crate::scan::ScannerScratch,
    out: &mut ParsedUnit,
) {
    let mut ctx = ExtractCtx {
        src,
        lang,
        rel_slash,
        lex: &scratch.lex,
        line_offs: &scratch.line_offs,
        out,
        sig_buf: &mut scratch.sig_buf,
        doc_buf: &mut scratch.doc_buf,
        line_hint: 0,
    };
    match lang {
        Lang::Rust => extract_rust(&mut ctx),
        Lang::Go => extract_go(&mut ctx),
        Lang::C | Lang::Cpp => extract_c_cpp(&mut ctx),
        Lang::TypeScript | Lang::Tsx | Lang::JavaScript => lang_ts_jvm::extract_ts_js(&mut ctx),
        Lang::Java => lang_ts_jvm::extract_java(&mut ctx),
        Lang::Solidity => lang_ts_jvm::extract_solidity(&mut ctx),
        Lang::Python | Lang::Sql => {}
    }
}

// ==================== RUST EXTRACTOR ====================
fn parse_rust_use_tree(
    ctx: &mut ExtractCtx<'_>,
    start: usize,
    end: usize,
    is_pub: bool,
    line: u32,
) {
    let toks = &ctx.lex.toks;
    let mut prefix = Vec::with_capacity(64);
    let mut i = start;
    while i < end {
        match toks[i].kind {
            TKind::Ident => {
                let s = toks[i].slice(ctx.src);
                if i + 2 < end
                    && toks[i + 1].kind == TKind::Ident
                    && toks[i + 1].slice(ctx.src) == b"as"
                {
                    let alias = toks[i + 2].slice(ctx.src);
                    let mut full = prefix.clone();
                    if !full.is_empty() && !full.ends_with(b"::") {
                        full.extend_from_slice(b"::");
                    }
                    full.extend_from_slice(s);
                    let ms = ctx.out.push_bytes(&full);
                    let im = ctx.out.push_bytes(s);
                    let al = ctx.out.push_bytes(alias);
                    ctx.out.imports.push(ExtractedImport {
                        module_spec: ms,
                        imported_sym: im,
                        local_alias: al,
                        line,
                        flags: if is_pub { IMP_FLAG_REEXPORT } else { 0 },
                    });
                    if is_pub {
                        let end_off = toks[end.min(toks.len() - 1)].off + 1;
                        ctx.emit_sym(
                            alias,
                            Span32::default(),
                            toks[start.saturating_sub(1)].off,
                            end_off,
                            None,
                            b"",
                            SymKind::TypeAlias,
                            SYM_FLAG_EXPORTED | SYM_FLAG_REEXPORT,
                            line,
                            line,
                            line,
                            false,
                        );
                        ctx.emit_ref(s, b"", u32::MAX, line, RefKind::ReExport, false);
                    }
                    i += 3;
                    continue;
                }
                if i + 1 < end && toks[i + 1].kind == TKind::Colon2 {
                    if prefix.len() > 1024 {
                        return;
                    }
                    if !prefix.is_empty() && !prefix.ends_with(b"::") {
                        prefix.extend_from_slice(b"::");
                    }
                    prefix.extend_from_slice(s);
                    prefix.extend_from_slice(b"::");
                    i += 2;
                    continue;
                }
                // Terminal imported symbol `use a::b::Foo;`
                let ms = ctx.out.push_bytes(prefix.strip_suffix(b"::").unwrap_or(&prefix));
                let im = ctx.out.push_bytes(s);
                ctx.out.imports.push(ExtractedImport {
                    module_spec: ms,
                    imported_sym: im,
                    local_alias: im,
                    line,
                    flags: if is_pub { IMP_FLAG_REEXPORT } else { 0 },
                });
                if is_pub && s != b"self" {
                    let end_off = toks[end.min(toks.len() - 1)].off + 1;
                    ctx.emit_sym(
                        s,
                        Span32::default(),
                        toks[start.saturating_sub(1)].off,
                        end_off,
                        None,
                        b"",
                        SymKind::TypeAlias,
                        SYM_FLAG_EXPORTED | SYM_FLAG_REEXPORT,
                        line,
                        line,
                        line,
                        false,
                    );
                    ctx.emit_ref(s, b"", u32::MAX, line, RefKind::ReExport, false);
                }
                i += 1;
            }
            TKind::Star => {
                let ms = ctx.out.push_bytes(prefix.strip_suffix(b"::").unwrap_or(&prefix));
                ctx.out.imports.push(ExtractedImport {
                    module_spec: ms,
                    imported_sym: Span32::default(),
                    local_alias: Span32::default(),
                    line,
                    flags: IMP_FLAG_WILDCARD | if is_pub { IMP_FLAG_REEXPORT } else { 0 },
                });
                i += 1;
            }
            TKind::LBrace => {
                if let Some(close_b) = ctx.lex.close_of(i) {
                    // Split comma-separated items inside `{ ... }`
                    let mut seg_s = i + 1;
                    let mut k = i + 1;
                    while k <= close_b {
                        if k == close_b || toks[k].kind == TKind::Comma {
                            if seg_s < k {
                                parse_rust_use_sub(ctx, &prefix, seg_s, k, is_pub, line, 0);
                            }
                            seg_s = k + 1;
                        } else if toks[k].kind == TKind::LBrace
                            && let Some(cb) = ctx.lex.close_of(k)
                        {
                            k = cb;
                        }
                        k += 1;
                    }
                    i = close_b + 1;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
}

fn parse_rust_use_sub(
    ctx: &mut ExtractCtx<'_>,
    base_prefix: &[u8],
    start: usize,
    end: usize,
    is_pub: bool,
    line: u32,
    depth: u8,
) {
    if depth > 24 || base_prefix.len() > 1024 {
        return;
    }
    let toks = &ctx.lex.toks;
    let mut sub_pfx = base_prefix.to_vec();
    let mut i = start;
    while i < end {
        if toks[i].kind == TKind::Star {
            let ms = ctx.out.push_bytes(sub_pfx.strip_suffix(b"::").unwrap_or(&sub_pfx));
            ctx.out.imports.push(ExtractedImport {
                module_spec: ms,
                imported_sym: Span32::default(),
                local_alias: Span32::default(),
                line,
                flags: IMP_FLAG_WILDCARD | if is_pub { IMP_FLAG_REEXPORT } else { 0 },
            });
            i += 1;
            continue;
        }
        if toks[i].kind == TKind::Ident {
            let s = toks[i].slice(ctx.src);
            // Only treat `self` as a leaf (`use foo::{self, self as bar}`) when NOT followed by `::`;
            // `{self::a::b::Foo}` must advance into the `Colon2` prefix accumulator right below!
            if s == b"self" && !(i + 1 < end && toks[i + 1].kind == TKind::Colon2) {
                let trimmed = sub_pfx.strip_suffix(b"::").unwrap_or(&sub_pfx);
                let leaf = trimmed.rsplit(|&b| b == b':').next().unwrap_or(trimmed);
                let alias_opt = if i + 2 < end
                    && toks[i + 1].kind == TKind::Ident
                    && toks[i + 1].slice(ctx.src) == b"as"
                    && toks[i + 2].kind == TKind::Ident
                {
                    let a = toks[i + 2].slice(ctx.src);
                    i += 2;
                    Some(a)
                } else {
                    None
                };
                if !trimmed.is_empty() {
                    let alias = alias_opt.unwrap_or(leaf);
                    let ms = ctx.out.push_bytes(trimmed);
                    let al = ctx.out.push_bytes(alias);
                    ctx.out.imports.push(ExtractedImport {
                        module_spec: ms,
                        imported_sym: Span32::default(),
                        local_alias: al,
                        line,
                        flags: if is_pub { IMP_FLAG_REEXPORT } else { 0 },
                    });
                    if is_pub && !alias.is_empty() && alias != b"_" {
                        ctx.emit_sym(
                            alias,
                            Span32::default(),
                            toks[start].off,
                            toks[end - 1].off + toks[end - 1].len as u32,
                            None,
                            b"",
                            SymKind::TypeAlias,
                            SYM_FLAG_EXPORTED | SYM_FLAG_REEXPORT,
                            line,
                            line,
                            line,
                            false,
                        );
                        if !leaf.is_empty() {
                            ctx.emit_ref(leaf, b"", u32::MAX, line, RefKind::ReExport, false);
                        }
                    }
                }
                i += 1;
                continue;
            }
            if i + 1 < end && toks[i + 1].kind == TKind::Colon2 {
                if sub_pfx.len() > 1024 {
                    return;
                }
                if !sub_pfx.is_empty() && !sub_pfx.ends_with(b"::") {
                    sub_pfx.extend_from_slice(b"::");
                }
                sub_pfx.extend_from_slice(s);
                sub_pfx.extend_from_slice(b"::");
                i += 2;
                continue;
            }
            let alias = if i + 2 < end
                && toks[i + 1].kind == TKind::Ident
                && toks[i + 1].slice(ctx.src) == b"as"
                && toks[i + 2].kind == TKind::Ident
            {
                let a = toks[i + 2].slice(ctx.src);
                i += 2;
                a
            } else {
                s
            };
            let ms = ctx.out.push_bytes(sub_pfx.strip_suffix(b"::").unwrap_or(&sub_pfx));
            let im = ctx.out.push_bytes(s);
            let al = ctx.out.push_bytes(alias);
            ctx.out.imports.push(ExtractedImport {
                module_spec: ms,
                imported_sym: im,
                local_alias: al,
                line,
                flags: if is_pub { IMP_FLAG_REEXPORT } else { 0 },
            });
            if is_pub {
                ctx.emit_sym(
                    alias,
                    Span32::default(),
                    toks[start].off,
                    toks[end - 1].off + toks[end - 1].len as u32,
                    None,
                    b"",
                    SymKind::TypeAlias,
                    SYM_FLAG_EXPORTED | SYM_FLAG_REEXPORT,
                    line,
                    line,
                    line,
                    false,
                );
                ctx.emit_ref(s, b"", u32::MAX, line, RefKind::ReExport, false);
            }
        } else if toks[i].kind == TKind::LBrace
            && let Some(cb) = ctx.lex.close_of(i)
        {
            let mut seg_s = i + 1;
            let mut k = i + 1;
            while k <= cb {
                if k == cb || toks[k].kind == TKind::Comma {
                    if seg_s < k {
                        parse_rust_use_sub(ctx, &sub_pfx, seg_s, k, is_pub, line, depth + 1);
                    }
                    seg_s = k + 1;
                } else if toks[k].kind == TKind::LBrace
                    && let Some(inner_cb) = ctx.lex.close_of(k)
                {
                    k = inner_cb;
                }
                k += 1;
            }
            i = cb;
        }
        i += 1;
    }
}

fn trim_byte_quotes(mut b: &[u8]) -> &[u8] {
    // Strip optional Rust raw/byte/c string prefix (`r"`, `r#"`, `br"`, `cr#"`, `b"`, `c"`) ONLY before quotes
    if let Some(rest) = b.strip_prefix(b"br").or_else(|| b.strip_prefix(b"cr")) {
        if rest.starts_with(b"\"") || rest.starts_with(b"#") {
            b = rest;
        }
    } else if let Some(rest) =
        b.strip_prefix(b"r").or_else(|| b.strip_prefix(b"b")).or_else(|| b.strip_prefix(b"c"))
        && (rest.starts_with(b"\"") || rest.starts_with(b"#"))
    {
        b = rest;
    }
    while b.first() == Some(&b'#') && b.last() == Some(&b'#') && b.len() >= 2 {
        b = &b[1..b.len() - 1];
    }
    if b.len() >= 2
        && ((b[0] == b'"' && b[b.len() - 1] == b'"')
            || (b[0] == b'`' && b[b.len() - 1] == b'`')
            || (b[0] == b'\'' && b[b.len() - 1] == b'\''))
    {
        &b[1..b.len() - 1]
    } else {
        b
    }
}

fn extract_rust_attr_meta(
    lex: &crate::scan::lex::LexScratch,
    src: &[u8],
    toks: &[Tok],
    open_b: usize,
    close_b: usize,
    route_out: &mut Vec<u8>,
) -> (bool, bool) {
    // Returns `(is_cfg_test, is_test_fn)` and extracts HTTP route macros like `#[get("/users")]`
    let mut is_cfg_test = false;
    let mut is_test_fn = false;
    if open_b + 1 < close_b && toks[open_b + 1].kind == TKind::Ident {
        let name = toks[open_b + 1].slice(src);
        if name == b"cfg" {
            let mut not_closes = [0usize; 8];
            let mut not_depth = 0usize;
            let mut k = open_b + 2;
            while k < close_b {
                while not_depth > 0 && k > not_closes[not_depth.min(8) - 1] {
                    not_depth -= 1;
                }
                let tk = toks[k];
                if tk.kind == TKind::Ident
                    && tk.slice(src) == b"not"
                    && k + 1 < close_b
                    && toks[k + 1].kind == TKind::LParen
                {
                    let cp = lex.close_of(k + 1).unwrap_or(close_b);
                    if not_depth < 8 {
                        not_closes[not_depth] = cp;
                    }
                    not_depth += 1;
                    k += 2;
                    continue;
                }
                if tk.kind == TKind::Ident && tk.slice(src) == b"test" {
                    let is_kv = (k > open_b + 2 && toks[k - 1].kind == TKind::Eq)
                        || (k + 1 < close_b && toks[k + 1].kind == TKind::Eq);
                    if !is_kv && not_depth == 0 {
                        is_cfg_test = true;
                    }
                }
                k += 1;
            }
        } else if name == b"test"
            || name == b"tokio" && toks.get(open_b + 3).is_some_and(|t| t.slice(src) == b"test")
        {
            is_test_fn = true;
        } else if matches!(name, b"get" | b"post" | b"put" | b"delete" | b"patch" | b"route") {
            for t in &toks[open_b + 2..close_b] {
                if t.kind == TKind::Str {
                    route_out.clear();
                    for &c in name {
                        route_out.push(c.to_ascii_uppercase());
                    }
                    route_out.push(b' ');
                    let raw = trim_byte_quotes(t.slice(src));
                    route_out.extend_from_slice(truncate_utf8_bytes(raw, 64));
                    break;
                }
            }
        }
    }
    (is_cfg_test, is_test_fn)
}

fn extract_rust(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut scopes = ScopeStack::new();
    let mut pending_doc: Option<Tok> = None;
    let mut pending_attr_line: Option<u32> = None;
    let mut next_cfg_test = false;
    let mut next_test_fn = false;
    let mut pending_route: Vec<u8> = Vec::new();
    let mut locals = LocalSet::new();
    let mut i = 0usize;

    while i < n {
        while scopes.last().is_some_and(|s| i >= s.close_tok) {
            scopes.pop();
        }
        let in_test_scope = scopes.last().is_some_and(|s| s.is_test_mod);
        let inherited_exported = scopes.last().is_some_and(|s| s.members_exported);
        let cur_type_scope =
            scopes.last().filter(|s| s.is_type_body).map(|s| s.name).unwrap_or_default();

        let t = toks[i];
        match t.kind {
            TKind::Doc => {
                // Reject inner doc `//!` as item doc; keep first `///` line of a doc block
                let sl = t.slice(ctx.src);
                if !sl.starts_with(b"//!") && !sl.starts_with(b"/*!") {
                    let ln = ctx.line(t.off);
                    pending_attr_line.get_or_insert(ln);
                    if pending_doc.is_none() {
                        pending_doc = Some(t);
                    }
                }
                i += 1;
            }
            TKind::Hash => {
                // `#[attr]` or `#![inner_attr]`
                let is_inner = i + 1 < n && toks[i + 1].kind == TKind::Bang;
                let brk_idx = if is_inner { i + 2 } else { i + 1 };
                if brk_idx < n
                    && toks[brk_idx].kind == TKind::LBrack
                    && let Some(close_b) = ctx.lex.close_of(brk_idx)
                {
                    if !is_inner {
                        let ln = ctx.line(t.off);
                        pending_attr_line.get_or_insert(ln);
                        let (ct, tf) = extract_rust_attr_meta(
                            ctx.lex,
                            ctx.src,
                            toks,
                            brk_idx,
                            close_b,
                            &mut pending_route,
                        );
                        next_cfg_test |= ct;
                        next_test_fn |= tf;
                    }
                    i = close_b + 1;
                    continue;
                }
                i += 1;
            }
            TKind::Ident => {
                let mut kw_idx = i;
                let mut is_pub = false;
                let mut is_async = false;
                let sig_start_off = t.off;

                // Consume Rust item modifiers: `pub(...)`, `default`, `const`, `async`, `unsafe`, `extern "..."`
                loop {
                    if kw_idx >= n
                        || toks[kw_idx].kind != TKind::Ident
                        || (toks[kw_idx].flags & TOK_FLAG_RAW_IDENT) != 0
                    {
                        break;
                    }
                    match toks[kw_idx].slice(ctx.src) {
                        b"pub" => {
                            is_pub = true;
                            kw_idx += 1;
                            if kw_idx < n
                                && toks[kw_idx].kind == TKind::LParen
                                && let Some(cp) = ctx.lex.close_of(kw_idx)
                            {
                                let inner =
                                    &ctx.src[toks[kw_idx].off as usize..=toks[cp].off as usize];
                                if inner.windows(4).any(|w| w == b"self") {
                                    is_pub = false;
                                }
                                kw_idx = cp + 1;
                            }
                        }
                        b"async" => {
                            is_async = true;
                            kw_idx += 1;
                        }
                        b"unsafe" | b"default" => kw_idx += 1,
                        b"extern" => {
                            kw_idx += 1;
                            if kw_idx < n && toks[kw_idx].kind == TKind::Str {
                                kw_idx += 1;
                            }
                        }
                        b"const" => {
                            // `const fn`, `const unsafe fn`, `const async fn`, `const extern "C" fn`
                            let mut probe = kw_idx + 1;
                            while probe < n {
                                if toks[probe].kind == TKind::Ident
                                    && (toks[probe].flags & TOK_FLAG_RAW_IDENT) == 0
                                {
                                    match toks[probe].slice(ctx.src) {
                                        b"unsafe" | b"async" => {
                                            probe += 1;
                                            continue;
                                        }
                                        b"extern" => {
                                            probe += 1;
                                            if probe < n && toks[probe].kind == TKind::Str {
                                                probe += 1;
                                            }
                                            continue;
                                        }
                                        _ => break,
                                    }
                                }
                                break;
                            }
                            if probe < n
                                && toks[probe].kind == TKind::Ident
                                && (toks[probe].flags & TOK_FLAG_RAW_IDENT) == 0
                                && toks[probe].slice(ctx.src) == b"fn"
                            {
                                kw_idx += 1;
                            } else {
                                break;
                            }
                        }
                        _ => break,
                    }
                }

                if kw_idx >= n
                    || toks[kw_idx].kind != TKind::Ident
                    || (toks[kw_idx].flags & TOK_FLAG_RAW_IDENT) != 0
                {
                    pending_doc = None;
                    pending_attr_line = None;
                    next_cfg_test = false;
                    next_test_fn = false;
                    pending_route.clear();
                    i = kw_idx.max(i + 1);
                    continue;
                }

                let kw = toks[kw_idx].slice(ctx.src);
                let decl_line = ctx.line(toks[kw_idx].off);
                let attr_line = pending_attr_line.unwrap_or(decl_line);
                let mut base_flags =
                    if is_pub || inherited_exported { SYM_FLAG_EXPORTED } else { 0 };
                if is_async {
                    base_flags |= SYM_FLAG_ASYNC;
                }
                if next_cfg_test || next_test_fn {
                    base_flags |= SYM_FLAG_TEST;
                }

                match kw {
                    b"use" => {
                        let mut semi = kw_idx + 1;
                        while semi < n && toks[semi].kind != TKind::Semi {
                            if toks[semi].kind == TKind::LBrace
                                && let Some(cb) = ctx.lex.close_of(semi)
                            {
                                semi = cb + 1;
                                continue;
                            }
                            semi += 1;
                        }
                        parse_rust_use_tree(ctx, kw_idx + 1, semi, is_pub, decl_line);
                        pending_doc = None;
                        pending_attr_line = None;
                        next_cfg_test = false;
                        next_test_fn = false;
                        pending_route.clear();
                        i = (semi + 1).min(n);
                    }
                    b"mod" if kw_idx + 1 < n && toks[kw_idx + 1].kind == TKind::Ident => {
                        let mname = toks[kw_idx + 1].slice(ctx.src);
                        let is_test_m = next_cfg_test || mname == b"tests" || mname == b"test";
                        if kw_idx + 2 < n && toks[kw_idx + 2].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(kw_idx + 2).unwrap_or(kw_idx + 2);
                            let end_ln = ctx.line(toks[cb].off);
                            let m_sp = ctx.out.push_bytes(mname);
                            ctx.emit_sym(
                                mname,
                                cur_type_scope,
                                sig_start_off,
                                toks[kw_idx + 1].off + toks[kw_idx + 1].len as u32,
                                pending_doc.take(),
                                b"",
                                SymKind::Module,
                                base_flags | if is_test_m { SYM_FLAG_TEST } else { 0 },
                                attr_line,
                                decl_line,
                                end_ln,
                                in_test_scope || is_test_m,
                            );
                            scopes.push(ScopeFrame {
                                close_tok: cb,
                                name: m_sp,
                                is_test_mod: in_test_scope || is_test_m,
                                is_type_body: false,
                                members_exported: false,
                            });
                            i = kw_idx + 3;
                        } else {
                            // External `mod foo;` -> record module decl + import edge to `foo.rs` / `foo/mod.rs`
                            let ms = ctx.out.push_bytes(mname);
                            ctx.out.imports.push(ExtractedImport {
                                module_spec: ms,
                                imported_sym: Span32::default(),
                                local_alias: ms,
                                line: decl_line,
                                flags: if is_pub { IMP_FLAG_REEXPORT } else { 0 },
                            });
                            ctx.emit_sym(
                                mname,
                                cur_type_scope,
                                sig_start_off,
                                toks[kw_idx + 1].off + toks[kw_idx + 1].len as u32,
                                pending_doc.take(),
                                b"",
                                SymKind::Module,
                                base_flags,
                                attr_line,
                                decl_line,
                                decl_line,
                                in_test_scope,
                            );
                            i = kw_idx + 2;
                        }
                        pending_attr_line = None;
                        next_cfg_test = false;
                        next_test_fn = false;
                        pending_route.clear();
                    }
                    b"struct" | b"enum" | b"trait" | b"union"
                        if kw_idx + 1 < n && toks[kw_idx + 1].kind == TKind::Ident =>
                    {
                        let tname = toks[kw_idx + 1].slice(ctx.src);
                        let kind = match kw {
                            b"struct" => SymKind::Struct,
                            b"enum" => SymKind::Enum,
                            b"trait" => SymKind::Trait,
                            _ => SymKind::Union,
                        };
                        let mut p = kw_idx + 2;
                        let mut sig_end = toks[kw_idx + 1].off + toks[kw_idx + 1].len as u32;
                        while p < n && !matches!(toks[p].kind, TKind::LBrace | TKind::Semi) {
                            sig_end = toks[p].off + toks[p].len as u32;
                            if toks[p].kind == TKind::LParen
                                && let Some(cp) = ctx.lex.close_of(p)
                            {
                                sig_end = toks[cp].off + 1;
                                p = cp + 1;
                                continue;
                            }
                            p += 1;
                        }
                        let mut end_ln = decl_line;
                        let mut next_i = p + 1;
                        if p < n && toks[p].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(p).unwrap_or(p);
                            end_ln = ctx.line(toks[cb].off);
                            if kind == SymKind::Trait {
                                // Enter trait body so trait method declarations are extracted under `Trait.method`!
                                let sp = ctx.out.push_bytes(tname);
                                scopes.push(ScopeFrame {
                                    close_tok: cb,
                                    name: sp,
                                    is_test_mod: in_test_scope || next_cfg_test,
                                    is_type_body: true,
                                    members_exported: is_pub || inherited_exported,
                                });
                                next_i = p + 1;
                            } else {
                                next_i = cb + 1;
                            }
                        }
                        ctx.emit_sym(
                            tname,
                            cur_type_scope,
                            sig_start_off,
                            sig_end,
                            pending_doc.take(),
                            &pending_route,
                            kind,
                            base_flags,
                            attr_line,
                            decl_line,
                            end_ln,
                            in_test_scope || next_cfg_test,
                        );
                        pending_attr_line = None;
                        next_cfg_test = false;
                        next_test_fn = false;
                        pending_route.clear();
                        i = next_i.min(n);
                    }
                    b"impl" => {
                        // Parse `impl<...> [Trait for] Type<...> [where ...] { ... }`
                        let mut p = kw_idx + 1;
                        if p < n && toks[p].kind == TKind::LAngle {
                            let mut ad = 1u32;
                            p += 1;
                            while p < n && ad > 0 {
                                match toks[p].kind {
                                    TKind::LAngle => ad += 1,
                                    TKind::RAngle => ad -= 1,
                                    TKind::LBrace => break,
                                    _ => {}
                                }
                                p += 1;
                            }
                        }
                        let mut first_ident: &[u8] = b"";
                        let mut for_type_ident: &[u8] = b"";
                        let mut saw_for = false;
                        let mut ad = 0u32;
                        while p < n && toks[p].kind != TKind::LBrace && toks[p].kind != TKind::Semi
                        {
                            match toks[p].kind {
                                TKind::LAngle => ad += 1,
                                TKind::RAngle => ad = ad.saturating_sub(1),
                                TKind::LParen | TKind::LBrack => {
                                    if let Some(cp) = ctx.lex.close_of(p) {
                                        p = cp + 1;
                                        continue;
                                    }
                                }
                                TKind::Ident if ad == 0 => {
                                    let s = toks[p].slice(ctx.src);
                                    if s == b"where" {
                                        while p < n && toks[p].kind != TKind::LBrace {
                                            p += 1;
                                        }
                                        break;
                                    } else if s == b"for" {
                                        saw_for = true;
                                    } else if !saw_for {
                                        first_ident = s;
                                    } else {
                                        for_type_ident = s;
                                    }
                                }
                                _ => {}
                            }
                            p += 1;
                        }
                        let target_type = if saw_for && !for_type_ident.is_empty() {
                            if !first_ident.is_empty() {
                                ctx.emit_ref(
                                    first_ident,
                                    for_type_ident,
                                    u32::MAX,
                                    decl_line,
                                    RefKind::Impl,
                                    in_test_scope || next_cfg_test,
                                );
                            }
                            for_type_ident
                        } else {
                            first_ident
                        };
                        if p < n && toks[p].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(p).unwrap_or(p);
                            let sp = ctx.out.push_bytes(target_type);
                            scopes.push(ScopeFrame {
                                close_tok: cb,
                                name: sp,
                                is_test_mod: in_test_scope || next_cfg_test,
                                is_type_body: true,
                                members_exported: saw_for,
                            });
                            i = p + 1;
                        } else {
                            i = (p + 1).min(n);
                        }
                        pending_doc = None;
                        pending_attr_line = None;
                        next_cfg_test = false;
                        next_test_fn = false;
                        pending_route.clear();
                    }
                    b"fn" if kw_idx + 1 < n && toks[kw_idx + 1].kind == TKind::Ident => {
                        let fname = toks[kw_idx + 1].slice(ctx.src);
                        let is_method = cur_type_scope.len > 0;
                        // Inherent impl methods in Rust with `pub` or trait methods are exported
                        let mut p = kw_idx + 2;
                        let mut open_params = None;
                        let mut close_params = None;
                        while p < n && !matches!(toks[p].kind, TKind::LBrace | TKind::Semi) {
                            if toks[p].kind == TKind::LParen
                                && let Some(cp) = ctx.lex.close_of(p)
                            {
                                if open_params.is_none() {
                                    open_params = Some(p);
                                    close_params = Some(cp);
                                }
                                p = cp + 1;
                                continue;
                            }
                            p += 1;
                        }
                        let sig_end = if p > kw_idx + 1 {
                            let last_sig = p - 1;
                            toks[last_sig].off + toks[last_sig].len as u32
                        } else {
                            toks[kw_idx + 1].off + toks[kw_idx + 1].len as u32
                        };
                        let is_proto = p < n && toks[p].kind == TKind::Semi;
                        let (end_ln, body_range) = if p < n && toks[p].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(p).unwrap_or(p);
                            (ctx.line(toks[cb].off), Some((p, cb)))
                        } else {
                            (decl_line, None)
                        };
                        let sym_id = ctx.emit_sym(
                            fname,
                            cur_type_scope,
                            sig_start_off,
                            sig_end,
                            pending_doc.take(),
                            &pending_route,
                            if is_method { SymKind::Method } else { SymKind::Function },
                            base_flags | if is_proto { SYM_FLAG_PROTOTYPE } else { 0 },
                            attr_line,
                            decl_line,
                            end_ln,
                            in_test_scope || next_cfg_test || next_test_fn,
                        );
                        if let Some((ob, cb)) = body_range {
                            locals.clear();
                            if let (Some(op), Some(cp)) = (open_params, close_params) {
                                collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                            }
                            scan_body_calls(
                                ctx,
                                sym_id,
                                ob,
                                cb,
                                in_test_scope || next_cfg_test || next_test_fn,
                                &mut locals,
                            );
                            i = cb + 1;
                        } else {
                            i = (p + 1).min(n);
                        }
                        pending_attr_line = None;
                        next_cfg_test = false;
                        next_test_fn = false;
                        pending_route.clear();
                    }
                    b"type" | b"const" | b"static"
                        if kw_idx + 1 < n && toks[kw_idx + 1].kind == TKind::Ident =>
                    {
                        let cname = toks[kw_idx + 1].slice(ctx.src);
                        let kind =
                            if kw == b"type" { SymKind::TypeAlias } else { SymKind::Constant };
                        let mut p = kw_idx + 2;
                        let mut sig_end = toks[kw_idx + 1].off + toks[kw_idx + 1].len as u32;
                        while p < n && toks[p].kind != TKind::Semi {
                            if toks[p].kind == TKind::Eq && kind == SymKind::Constant {
                                break;
                            }
                            if matches!(toks[p].kind, TKind::LBrace | TKind::LParen | TKind::LBrack)
                                && let Some(cb) = ctx.lex.close_of(p)
                            {
                                sig_end = toks[cb].off + 1;
                                p = cb + 1;
                                continue;
                            }
                            sig_end = toks[p].off + toks[p].len as u32;
                            p += 1;
                        }
                        let mut semi = p;
                        while semi < n && toks[semi].kind != TKind::Semi {
                            if matches!(
                                toks[semi].kind,
                                TKind::LBrace | TKind::LParen | TKind::LBrack
                            ) && let Some(cb) = ctx.lex.close_of(semi)
                            {
                                semi = cb + 1;
                                continue;
                            }
                            semi += 1;
                        }
                        let end_ln = if semi < n { ctx.line(toks[semi].off) } else { decl_line };
                        if cname != b"_" {
                            ctx.emit_sym(
                                cname,
                                cur_type_scope,
                                sig_start_off,
                                sig_end,
                                pending_doc.take(),
                                b"",
                                kind,
                                base_flags,
                                attr_line,
                                decl_line,
                                end_ln,
                                in_test_scope || next_cfg_test,
                            );
                        }
                        pending_doc = None;
                        pending_attr_line = None;
                        next_cfg_test = false;
                        next_test_fn = false;
                        pending_route.clear();
                        i = (semi + 1).min(n);
                    }
                    b"macro_rules"
                        if kw_idx + 2 < n
                            && toks[kw_idx + 1].kind == TKind::Bang
                            && toks[kw_idx + 2].kind == TKind::Ident =>
                    {
                        let mname = toks[kw_idx + 2].slice(ctx.src);
                        let sig_end = toks[kw_idx + 2].off + toks[kw_idx + 2].len as u32;
                        let mut end_ln = decl_line;
                        let mut next_i = kw_idx + 3;
                        if next_i < n
                            && matches!(
                                toks[next_i].kind,
                                TKind::LBrace | TKind::LParen | TKind::LBrack
                            )
                            && let Some(cb) = ctx.lex.close_of(next_i)
                        {
                            end_ln = ctx.line(toks[cb].off);
                            next_i = cb + 1;
                        }
                        ctx.emit_sym(
                            mname,
                            Span32::default(),
                            sig_start_off,
                            sig_end,
                            pending_doc.take(),
                            b"",
                            SymKind::Macro,
                            SYM_FLAG_EXPORTED,
                            attr_line,
                            decl_line,
                            end_ln,
                            in_test_scope || next_cfg_test,
                        );
                        pending_attr_line = None;
                        next_cfg_test = false;
                        next_test_fn = false;
                        pending_route.clear();
                        i = next_i.min(n);
                    }
                    _ => {
                        pending_doc = None;
                        pending_attr_line = None;
                        next_cfg_test = false;
                        next_test_fn = false;
                        pending_route.clear();
                        i = kw_idx + 1;
                    }
                }
            }
            _ => {
                if !matches!(t.kind, TKind::Semi) {
                    pending_doc = None;
                    pending_attr_line = None;
                    next_cfg_test = false;
                    next_test_fn = false;
                    pending_route.clear();
                }
                i += 1;
            }
        }
    }
}

// ==================== GO EXTRACTOR ====================
fn is_go_exported(name: &[u8]) -> bool {
    name.first().is_some_and(|b| b.is_ascii_uppercase())
}

fn extract_go(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut pending_doc: Option<Tok> = None;
    let mut pending_doc_line: Option<u32> = None;
    let mut locals = LocalSet::new();
    let mut i = 0usize;

    while i < n {
        let t = toks[i];
        match t.kind {
            TKind::LBrace => {
                // Skip any unexpected package-level `{ ... }` block so inner `func` literals aren't misread as top-level
                pending_doc = None;
                pending_doc_line = None;
                i = ctx.lex.close_of(i).map_or(i + 1, |cb| cb + 1);
            }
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
                let decl_line = ctx.line(t.off);
                let attr_line = pending_doc_line.unwrap_or(decl_line);
                match kw {
                    b"import" => {
                        if i + 1 < n && toks[i + 1].kind == TKind::LParen {
                            let cp = ctx.lex.close_of(i + 1).unwrap_or(i + 1);
                            let mut k = i + 2;
                            while k < cp {
                                if toks[k].kind == TKind::Str {
                                    let raw = trim_byte_quotes(toks[k].slice(ctx.src));
                                    let alias = if k > i + 2 && toks[k - 1].kind == TKind::Ident {
                                        toks[k - 1].slice(ctx.src)
                                    } else {
                                        raw.rsplit(|&b| b == b'/').next().unwrap_or(raw)
                                    };
                                    let ms = ctx.out.push_bytes(raw);
                                    let al = ctx.out.push_bytes(alias);
                                    let ln = ctx.line(toks[k].off);
                                    ctx.out.imports.push(ExtractedImport {
                                        module_spec: ms,
                                        imported_sym: Span32::default(),
                                        local_alias: al,
                                        line: ln,
                                        flags: 0,
                                    });
                                }
                                k += 1;
                            }
                            i = cp + 1;
                        } else if i + 1 < n {
                            let (alias, str_idx) = if toks[i + 1].kind == TKind::Str {
                                (None, i + 1)
                            } else if i + 2 < n && toks[i + 2].kind == TKind::Str {
                                (Some(toks[i + 1].slice(ctx.src)), i + 2)
                            } else {
                                (None, 0)
                            };
                            if str_idx != 0 {
                                let raw = trim_byte_quotes(toks[str_idx].slice(ctx.src));
                                let al_b = alias.unwrap_or_else(|| {
                                    raw.rsplit(|&b| b == b'/').next().unwrap_or(raw)
                                });
                                let ms = ctx.out.push_bytes(raw);
                                let al = ctx.out.push_bytes(al_b);
                                ctx.out.imports.push(ExtractedImport {
                                    module_spec: ms,
                                    imported_sym: Span32::default(),
                                    local_alias: al,
                                    line: decl_line,
                                    flags: 0,
                                });
                                i = str_idx + 1;
                            } else {
                                i += 1;
                            }
                        } else {
                            i += 1;
                        }
                        pending_doc = None;
                        pending_doc_line = None;
                    }
                    b"func" => {
                        let at_decl_start = i == 0
                            || matches!(toks[i - 1].kind, TKind::Semi | TKind::Doc | TKind::RBrace)
                            || (ctx.line(toks[i - 1].off) < decl_line
                                && !matches!(
                                    toks[i - 1].kind,
                                    TKind::Eq | TKind::Comma | TKind::LParen | TKind::Colon
                                ));
                        let mut p = i + 1;
                        let mut recv_scope = Span32::default();
                        let mut is_named_decl = false;
                        // Top-level Go function `func Foo(...)` or method `func (s *Server[T]) Handle(...)`:
                        // require statement start AND `(` or `[` immediately after the function/method name!
                        if at_decl_start {
                            if p < n
                                && toks[p].kind == TKind::LParen
                                && let Some(cp) = ctx.lex.close_of(p)
                                && cp + 2 < n
                                && toks[cp + 1].kind == TKind::Ident
                                && matches!(toks[cp + 2].kind, TKind::LParen | TKind::LBrack)
                            {
                                let mut rtype: &[u8] = b"";
                                let mut rk = p + 1;
                                while rk < cp {
                                    if toks[rk].kind == TKind::LBrack
                                        && let Some(cb) = ctx.lex.close_of(rk)
                                    {
                                        rk = cb + 1;
                                        continue;
                                    }
                                    if toks[rk].kind == TKind::Ident {
                                        rtype = toks[rk].slice(ctx.src);
                                    }
                                    rk += 1;
                                }
                                if !rtype.is_empty() {
                                    recv_scope = ctx.out.push_bytes(rtype);
                                }
                                p = cp + 1;
                                is_named_decl = true;
                            } else if p + 1 < n
                                && toks[p].kind == TKind::Ident
                                && matches!(toks[p + 1].kind, TKind::LParen | TKind::LBrack)
                            {
                                is_named_decl = true;
                            }
                        }
                        if is_named_decl {
                            let fname = toks[p].slice(ctx.src);
                            let mut q = p + 1;
                            let mut open_params = None;
                            let mut close_params = None;
                            let mut last_line = decl_line;
                            while q < n && !matches!(toks[q].kind, TKind::LBrace | TKind::Semi) {
                                let q_line = ctx.line(toks[q].off);
                                // Go ASI: a newline after `)` or return type (not after `,`) ends a bodyless prototype!
                                if open_params.is_some()
                                    && q_line > last_line
                                    && q > p + 1
                                    && toks[q - 1].kind != TKind::Comma
                                {
                                    break;
                                }
                                if toks[q].kind == TKind::LParen
                                    && let Some(cp) = ctx.lex.close_of(q)
                                {
                                    if open_params.is_none() {
                                        open_params = Some(q);
                                        close_params = Some(cp);
                                    }
                                    last_line = ctx.line(toks[cp].off);
                                    q = cp + 1;
                                    continue;
                                }
                                if toks[q].kind == TKind::LBrack
                                    && let Some(cb) = ctx.lex.close_of(q)
                                {
                                    last_line = ctx.line(toks[cb].off);
                                    q = cb + 1;
                                    continue;
                                }
                                if q_line > last_line + 12 {
                                    break;
                                }
                                last_line = q_line;
                                q += 1;
                            }
                            let sig_end = if q > p {
                                toks[q - 1].off + toks[q - 1].len as u32
                            } else {
                                toks[p].off + toks[p].len as u32
                            };
                            let is_test =
                                fname.starts_with(b"Test") || fname.starts_with(b"Benchmark");
                            let is_proto = !(q < n && toks[q].kind == TKind::LBrace);
                            let flags = (if is_go_exported(fname) { SYM_FLAG_EXPORTED } else { 0 })
                                | (if is_test { SYM_FLAG_TEST } else { 0 })
                                | (if is_proto { SYM_FLAG_PROTOTYPE } else { 0 });
                            let (end_ln, body) = if q < n && toks[q].kind == TKind::LBrace {
                                let cb = ctx.lex.close_of(q).unwrap_or(q);
                                (ctx.line(toks[cb].off), Some((q, cb)))
                            } else {
                                (decl_line, None)
                            };
                            let sym_id = ctx.emit_sym(
                                fname,
                                recv_scope,
                                t.off,
                                sig_end,
                                pending_doc.take(),
                                b"",
                                if recv_scope.len > 0 {
                                    SymKind::Method
                                } else {
                                    SymKind::Function
                                },
                                flags,
                                attr_line,
                                decl_line,
                                end_ln,
                                is_test,
                            );
                            if let Some((ob, cb)) = body {
                                locals.clear();
                                if let (Some(op), Some(cp)) = (open_params, close_params) {
                                    collect_param_locals(ctx.src, toks, op, cp, &mut locals);
                                }
                                scan_body_calls(ctx, sym_id, ob, cb, is_test, &mut locals);
                                i = cb + 1;
                            } else {
                                i = if q < n && toks[q].kind == TKind::Semi { q + 1 } else { q };
                            }
                        } else if p < n && toks[p].kind == TKind::LParen {
                            // Anonymous `func(...) Ret { ... }` literal or `func(...) Ret` type:
                            // skip signature and scan/skip `{ ... }` body so inner `var`/`type` never leak!
                            let mut q = p;
                            let mut base_ln = decl_line;
                            if let Some(cp) = ctx.lex.close_of(q) {
                                base_ln = ctx.line(toks[cp].off);
                                q = cp + 1;
                            }
                            let lim = (q + 256).min(n);
                            while q < lim
                                && !matches!(
                                    toks[q].kind,
                                    TKind::LBrace
                                        | TKind::Semi
                                        | TKind::Comma
                                        | TKind::RParen
                                        | TKind::RBrack
                                )
                            {
                                let q_ln = ctx.line(toks[q].off);
                                if q_ln > base_ln && q > p && toks[q - 1].kind != TKind::Comma {
                                    break;
                                }
                                if matches!(toks[q].kind, TKind::LParen | TKind::LBrack)
                                    && let Some(cp) = ctx.lex.close_of(q)
                                {
                                    base_ln = ctx.line(toks[cp].off);
                                    q = cp + 1;
                                    continue;
                                }
                                base_ln = q_ln;
                                q += 1;
                            }
                            if q < n
                                && toks[q].kind == TKind::LBrace
                                && let Some(cb) = ctx.lex.close_of(q)
                            {
                                locals.clear();
                                if let Some(cp) = ctx.lex.close_of(p) {
                                    collect_param_locals(ctx.src, toks, p, cp, &mut locals);
                                }
                                scan_body_calls(ctx, u32::MAX, q, cb, false, &mut locals);
                                i = cb + 1;
                            } else {
                                i = q.max(p + 1);
                            }
                        } else {
                            i = p + 1;
                        }
                        pending_doc = None;
                        pending_doc_line = None;
                    }
                    b"type" => {
                        if i + 1 < n && toks[i + 1].kind == TKind::Ident {
                            let tname = toks[i + 1].slice(ctx.src);
                            let mut p = i + 2;
                            if p < n
                                && toks[p].kind == TKind::LBrack
                                && let Some(cb) = ctx.lex.close_of(p)
                            {
                                p = cb + 1;
                            }
                            if p < n && toks[p].kind == TKind::Eq {
                                p += 1;
                            }
                            let kw2 = if p < n && toks[p].kind == TKind::Ident {
                                toks[p].slice(ctx.src)
                            } else {
                                b""
                            };
                            let kind = match kw2 {
                                b"struct" => SymKind::Struct,
                                b"interface" => SymKind::Interface,
                                _ => SymKind::TypeAlias,
                            };
                            let mut end_ln = decl_line;
                            let mut sig_end = toks[i + 1].off + toks[i + 1].len as u32;
                            let mut next_i = p + 1;
                            if matches!(kind, SymKind::Struct | SymKind::Interface)
                                && p + 1 < n
                                && toks[p + 1].kind == TKind::LBrace
                            {
                                sig_end = toks[p].off + toks[p].len as u32;
                                let cb = ctx.lex.close_of(p + 1).unwrap_or(p + 1);
                                end_ln = ctx.line(toks[cb].off);
                                next_i = cb + 1;
                            }
                            ctx.emit_sym(
                                tname,
                                Span32::default(),
                                t.off,
                                sig_end,
                                pending_doc.take(),
                                b"",
                                kind,
                                if is_go_exported(tname) { SYM_FLAG_EXPORTED } else { 0 },
                                attr_line,
                                decl_line,
                                end_ln,
                                false,
                            );
                            i = next_i.min(n);
                        } else if i + 1 < n
                            && toks[i + 1].kind == TKind::LParen
                            && let Some(cp) = ctx.lex.close_of(i + 1)
                        {
                            // Grouped Go `type ( Foo struct { ... }; Bar interface { ... }; Baz = int )`
                            let mut g = i + 2;
                            let mut g_doc: Option<Tok> = None;
                            while g < cp {
                                match toks[g].kind {
                                    TKind::Doc => {
                                        if g_doc.is_none() {
                                            g_doc = Some(toks[g]);
                                        }
                                        g += 1;
                                    }
                                    TKind::Semi => {
                                        g_doc = None;
                                        g += 1;
                                    }
                                    TKind::Ident => {
                                        let tname = toks[g].slice(ctx.src);
                                        let g_ln = ctx.line(toks[g].off);
                                        let g_attr = g_doc.map_or(g_ln, |d| ctx.line(d.off));
                                        let mut p = g + 1;
                                        if p < cp
                                            && toks[p].kind == TKind::LBrack
                                            && let Some(cb) = ctx.lex.close_of(p)
                                        {
                                            p = cb + 1;
                                        }
                                        if p < cp && toks[p].kind == TKind::Eq {
                                            p += 1;
                                        }
                                        let kw2 = if p < cp && toks[p].kind == TKind::Ident {
                                            toks[p].slice(ctx.src)
                                        } else {
                                            b""
                                        };
                                        let kind = match kw2 {
                                            b"struct" => SymKind::Struct,
                                            b"interface" => SymKind::Interface,
                                            _ => SymKind::TypeAlias,
                                        };
                                        let mut end_ln = g_ln;
                                        let mut sig_end = toks[g].off + toks[g].len as u32;
                                        let mut next_g = p;
                                        if matches!(kind, SymKind::Struct | SymKind::Interface)
                                            && p + 1 < cp
                                            && toks[p + 1].kind == TKind::LBrace
                                        {
                                            sig_end = toks[p].off + toks[p].len as u32;
                                            let cb = ctx.lex.close_of(p + 1).unwrap_or(p + 1);
                                            end_ln = ctx.line(toks[cb].off);
                                            next_g = cb + 1;
                                        } else {
                                            while next_g < cp
                                                && toks[next_g].kind != TKind::Semi
                                                && ctx.line(toks[next_g].off) == g_ln
                                            {
                                                if matches!(
                                                    toks[next_g].kind,
                                                    TKind::LParen | TKind::LBrace | TKind::LBrack
                                                ) && let Some(cb) = ctx.lex.close_of(next_g)
                                                {
                                                    next_g = cb + 1;
                                                    continue;
                                                }
                                                next_g += 1;
                                            }
                                        }
                                        ctx.emit_sym(
                                            tname,
                                            Span32::default(),
                                            toks[g].off,
                                            sig_end,
                                            g_doc.take(),
                                            b"",
                                            kind,
                                            if is_go_exported(tname) {
                                                SYM_FLAG_EXPORTED
                                            } else {
                                                0
                                            },
                                            g_attr,
                                            g_ln,
                                            end_ln,
                                            false,
                                        );
                                        g = next_g.max(g + 1);
                                    }
                                    _ => g += 1,
                                }
                            }
                            i = cp + 1;
                        } else {
                            i += 1;
                        }
                        pending_doc = None;
                        pending_doc_line = None;
                    }
                    b"const" | b"var" => {
                        if i + 1 < n && toks[i + 1].kind == TKind::Ident {
                            let cname = toks[i + 1].slice(ctx.src);
                            ctx.emit_sym(
                                cname,
                                Span32::default(),
                                t.off,
                                toks[i + 1].off + toks[i + 1].len as u32,
                                pending_doc.take(),
                                b"",
                                SymKind::Constant,
                                if is_go_exported(cname) { SYM_FLAG_EXPORTED } else { 0 },
                                attr_line,
                                decl_line,
                                decl_line,
                                false,
                            );
                            i += 2;
                        } else if i + 1 < n
                            && toks[i + 1].kind == TKind::LParen
                            && let Some(cp) = ctx.lex.close_of(i + 1)
                        {
                            // Grouped Go `const ( A = 1; B = iota )` / `var ( DefaultTimeout = ... )`
                            let mut g = i + 2;
                            let mut g_doc: Option<Tok> = None;
                            while g < cp {
                                match toks[g].kind {
                                    TKind::Doc => {
                                        if g_doc.is_none() {
                                            g_doc = Some(toks[g]);
                                        }
                                        g += 1;
                                    }
                                    TKind::Semi => {
                                        g_doc = None;
                                        g += 1;
                                    }
                                    TKind::Ident => {
                                        let cname = toks[g].slice(ctx.src);
                                        let g_ln = ctx.line(toks[g].off);
                                        let g_attr = g_doc.map_or(g_ln, |d| ctx.line(d.off));
                                        if cname != b"_" {
                                            ctx.emit_sym(
                                                cname,
                                                Span32::default(),
                                                toks[g].off,
                                                toks[g].off + toks[g].len as u32,
                                                g_doc.take(),
                                                b"",
                                                SymKind::Constant,
                                                if is_go_exported(cname) {
                                                    SYM_FLAG_EXPORTED
                                                } else {
                                                    0
                                                },
                                                g_attr,
                                                g_ln,
                                                g_ln,
                                                false,
                                            );
                                        } else {
                                            g_doc = None;
                                        }
                                        let mut end_ln_probe = g_ln;
                                        g += 1;
                                        while g < cp && toks[g].kind != TKind::Semi {
                                            if ctx.line(toks[g].off) > end_ln_probe {
                                                break;
                                            }
                                            if matches!(
                                                toks[g].kind,
                                                TKind::LParen | TKind::LBrace | TKind::LBrack
                                            ) && let Some(cb) = ctx.lex.close_of(g)
                                            {
                                                end_ln_probe = ctx.line(toks[cb].off);
                                                g = cb + 1;
                                                continue;
                                            }
                                            g += 1;
                                        }
                                    }
                                    _ => g += 1,
                                }
                            }
                            i = cp + 1;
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
                pending_doc = None;
                pending_doc_line = None;
                i += 1;
            }
        }
    }
}

// ==================== C / C++ EXTRACTOR ====================
fn extract_c_cpp(ctx: &mut ExtractCtx<'_>) {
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
