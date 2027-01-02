//! Structural declaration, import, and shadowed-scope call extractors for Rust and Go,
//! plus shared body reference extraction used across all brace-scoped languages.

use crate::{
    auth::fnv1a_64,
    model::{
        ExtractedImport, ExtractedRef, ExtractedSym, Lang, ParsedUnit, REF_FLAG_QUALIFIED,
        REF_FLAG_STATIC_PATH, REF_FLAG_TEST, RefKind, SYM_FLAG_ASYNC, SYM_FLAG_ENUM_VARIANT,
        SYM_FLAG_EXPORTED, SYM_FLAG_MOCK, SYM_FLAG_PROTOTYPE, SYM_FLAG_REEXPORT, SYM_FLAG_TEST,
        Span32, SymKind, is_mock_name_or_path, truncate_utf8_bytes,
    },
    scan::{
        PendingMeta, ScannerScratch, clean_doc_summary, lang_cpp, lang_ts_jvm,
        lex::{LexScratch, TKind, TOK_FLAG_EXPR_END, TOK_FLAG_FAT_ARROW, TOK_FLAG_RAW_IDENT, Tok},
        normalize_sig_bytes, push_http_route, scan_params_to_body, skip_angles, skip_to_semi,
    },
    simd::line_for_offset,
};

#[derive(Clone, Copy, Default)]
pub(in crate::scan) struct ScopeFrame {
    pub close_tok: usize,
    pub name: Span32,
    pub is_test_mod: bool,
    pub is_type_body: bool,
    pub members_exported: bool,
}

/// Zero-heap-allocation stack for `<= 8` nested scopes (spilling to heap only on deeper nesting).
pub(in crate::scan) struct ScopeStack {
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

pub(in crate::scan) struct ExtractCtx<'a> {
    pub src: &'a [u8],
    pub lang: Lang,
    pub rel_slash: &'a str,
    pub lex: &'a LexScratch,
    pub line_offs: &'a [u32],
    pub out: &'a mut ParsedUnit,
    pub sig_buf: &'a mut Vec<u8>,
    pub doc_buf: &'a mut Vec<u8>,
    pub line_hint: usize,
    pub self_type: Span32,
}

impl<'a> ExtractCtx<'a> {
    #[inline]
    pub fn line(&mut self, byte_off: u32) -> u32 {
        line_for_offset(self.line_offs, byte_off, &mut self.line_hint)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_sym(
        &mut self,
        name_b: &[u8],
        scope: Span32,
        sig_start_off: u32,
        sig_end_off: u32,
        raw_doc: Span32,
        route: Span32,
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
        let doc = if raw_doc.len > 0 {
            let d0 = (raw_doc.off as usize).min(self.src.len());
            let d1 = (d0 + raw_doc.len as usize).min(self.src.len());
            clean_doc_summary(&self.src[d0..d1], self.doc_buf);
            self.out.push_bytes(self.doc_buf)
        } else {
            Span32::default()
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

    #[allow(clippy::too_many_arguments)]
    pub fn emit_callable(
        &mut self,
        name_b: &[u8],
        scope: Span32,
        sig_start_off: u32,
        sig_end_off: u32,
        meta: &mut PendingMeta,
        kind: SymKind,
        base_flags: u8,
        attr_line: u32,
        decl_line: u32,
        no_body_end_line: u32,
        body_tok: usize,
        params: Option<(usize, usize)>,
        in_test: bool,
        locals: &mut LocalSet,
    ) -> usize {
        let toks = &self.lex.toks;
        let n = toks.len();
        let has_body = body_tok < n && toks[body_tok].kind == TKind::LBrace;
        let is_proto = if self.lang == Lang::Rust {
            body_tok < n && toks[body_tok].kind == TKind::Semi
        } else {
            !has_body
                && (matches!(kind, SymKind::Function | SymKind::Method)
                    || (kind == SymKind::Constructor && self.lang != Lang::Solidity))
        };
        let (end_ln, cb_opt) = if has_body {
            let cb = self.lex.close_of(body_tok).unwrap_or(body_tok);
            (self.line(toks[cb].off), Some(cb))
        } else {
            (no_body_end_line, None)
        };
        let sym_id = self.emit_sym(
            name_b,
            scope,
            sig_start_off,
            sig_end_off,
            meta.doc,
            meta.route,
            kind,
            base_flags | if is_proto { SYM_FLAG_PROTOTYPE } else { 0 },
            attr_line,
            decl_line,
            end_ln,
            in_test,
        );
        if let Some((op, _)) = params {
            let mut sig_tok_start = op;
            if matches!(self.lang, Lang::Java | Lang::C | Lang::Cpp | Lang::Solidity) {
                let mut back = 0usize;
                while sig_tok_start > 0 && back < 16 && toks[sig_tok_start - 1].off >= sig_start_off
                {
                    sig_tok_start -= 1;
                    back += 1;
                }
            }
            let scope_self_b = if scope.len > 0 {
                // Copy scope bytes aside on stack if short so `self` can borrow mutably.
                let sb = self.out.bytes_at(scope);
                let mut tmp = [0u8; 128];
                let sl = sb.len().min(tmp.len());
                tmp[..sl].copy_from_slice(&sb[..sl]);
                Some((tmp, sl))
            } else {
                None
            };
            self.emit_pascal_type_refs_ex(
                sig_tok_start,
                body_tok.min(n),
                sym_id,
                name_b,
                scope_self_b.as_ref().map_or(b"" as &[u8], |(b, l)| &b[..*l]),
                false,
                in_test,
            );
        } else if self.lang == Lang::Solidity
            && kind == SymKind::Struct
            && let Some(cb) = cb_opt
        {
            self.emit_pascal_type_refs(body_tok + 1, cb, sym_id, name_b, false, in_test);
        }
        meta.clear();
        if let Some(cb) = cb_opt {
            if matches!(
                kind,
                SymKind::Function | SymKind::Method | SymKind::Constructor | SymKind::Modifier
            ) {
                locals.clear();
                if let Some((op, cp)) = params {
                    collect_param_locals(self.src, toks, op, cp, locals);
                }
                scan_body_calls(self, sym_id, body_tok, cb, in_test, locals);
            }
            cb + 1
        } else if body_tok < n && toks[body_tok].kind == TKind::Semi {
            body_tok + 1
        } else {
            body_tok.min(n)
        }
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

    pub fn emit_reexport(
        &mut self,
        alias: &[u8],
        orig: &[u8],
        sig_start: u32,
        sig_end: u32,
        line: u32,
    ) {
        self.emit_sym(
            alias,
            Span32::default(),
            sig_start,
            sig_end,
            Span32::default(),
            Span32::default(),
            SymKind::TypeAlias,
            SYM_FLAG_EXPORTED | SYM_FLAG_REEXPORT,
            line,
            line,
            line,
            false,
        );
        if !orig.is_empty() {
            self.emit_ref(orig, b"", u32::MAX, line, RefKind::ReExport, false);
        }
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
        if enclosing_sym != u32::MAX
            && self.out.refs.iter().rev().take(24).any(|r| {
                r.enclosing_sym == enclosing_sym
                    && r.kind == kind
                    && self.out.bytes_at(r.name) == name_b
                    && self.out.bytes_at(r.qualifier) == qual_b
            })
        {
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

    /// Emits deduplicated `RefKind::TypeRef` edges for domain `PascalCase` types referenced in
    /// function/method parameter & return headers, struct/interface/class fields, and type aliases.
    pub fn emit_pascal_type_refs(
        &mut self,
        start_tok: usize,
        end_tok: usize,
        enclosing_sym: u32,
        self_name: &[u8],
        enum_payload_only: bool,
        in_test: bool,
    ) {
        self.emit_pascal_type_refs_ex(
            start_tok,
            end_tok,
            enclosing_sym,
            self_name,
            b"",
            enum_payload_only,
            in_test,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_pascal_type_refs_ex(
        &mut self,
        start_tok: usize,
        end_tok: usize,
        enclosing_sym: u32,
        self_name: &[u8],
        extra_skip_name: &[u8],
        enum_payload_only: bool,
        in_test: bool,
    ) {
        let toks = &self.lex.toks;
        let n = toks.len();
        let end = end_tok.min(n);
        let mut inner_depth = 0i32;
        let mut emitted = 0usize;
        for k in start_tok..end {
            match toks[k].kind {
                TKind::LParen | TKind::LBrace | TKind::LBrack => {
                    inner_depth += 1;
                    continue;
                }
                TKind::RParen | TKind::RBrace | TKind::RBrack => {
                    inner_depth = (inner_depth - 1).max(0);
                    continue;
                }
                TKind::Ident => {}
                _ => continue,
            }
            if enum_payload_only && inner_depth == 0 {
                continue;
            }
            let id = toks[k].slice(self.src);
            if id.len() < 2
                || !id[0].is_ascii_uppercase()
                || !id.iter().any(u8::is_ascii_lowercase)
                || id == self_name
                || (!extra_skip_name.is_empty() && id == extra_skip_name)
                || is_std_wrapper_type(id)
            {
                continue;
            }
            // Skip `field: Type` / `param?: Type` declaration names (`::` is lexed as `Colon2`).
            let next_is_single_colon = k + 1 < n && toks[k + 1].kind == TKind::Colon;
            let next_is_opt_colon = k + 2 < n
                && toks[k + 1].slice(self.src) == b"?"
                && toks[k + 2].kind == TKind::Colon;
            if next_is_single_colon || next_is_opt_colon {
                continue;
            }
            // In Go (`Pool *ConnPool`, `Req RequestDto`, `Items []ItemDto`), skip field/param names.
            if self.lang == Lang::Go
                && k + 1 < end
                && (matches!(toks[k + 1].kind, TKind::Ident | TKind::Star | TKind::LBrack)
                    || toks[k + 1].slice(self.src) == b"<-")
            {
                continue;
            }
            // In C/C++/Java/Solidity (`ConnPool* Pool)`), skip PascalCase variable names after types.
            if matches!(self.lang, Lang::C | Lang::Cpp | Lang::Java | Lang::Solidity)
                && k >= 1
                && k + 1 < n
                && matches!(
                    toks[k + 1].kind,
                    TKind::Comma | TKind::RParen | TKind::Semi | TKind::Eq
                )
                && ((toks[k - 1].kind == TKind::Ident
                    && !is_decl_modifier_or_kw(toks[k - 1].slice(self.src)))
                    || matches!(toks[k - 1].kind, TKind::Star | TKind::RAngle | TKind::RBrack)
                    || toks[k - 1].slice(self.src) == b"&")
            {
                continue;
            }
            let (qual_b, extra_flags) =
                if k >= 2 && toks[k - 1].kind == TKind::Dot && toks[k - 2].kind == TKind::Ident {
                    (toks[k - 2].slice(self.src), 0)
                } else if k >= 2
                    && toks[k - 1].kind == TKind::Colon2
                    && toks[k - 2].kind == TKind::Ident
                {
                    (toks[k - 2].slice(self.src), REF_FLAG_STATIC_PATH)
                } else {
                    (&b""[..], 0)
                };
            let ln = self.line(toks[k].off);
            self.emit_ref_ex(id, qual_b, enclosing_sym, ln, RefKind::TypeRef, in_test, extra_flags);
            emitted += 1;
            if emitted >= 64 {
                break;
            }
        }
    }
}

fn is_decl_modifier_or_kw(w: &[u8]) -> bool {
    matches!(
        w,
        b"public"
            | b"private"
            | b"protected"
            | b"static"
            | b"final"
            | b"abstract"
            | b"synchronized"
            | b"native"
            | b"transient"
            | b"volatile"
            | b"strictfp"
            | b"default"
            | b"sealed"
            | b"throws"
            | b"extends"
            | b"implements"
            | b"permits"
            | b"is"
            | b"returns"
            | b"return"
            | b"const"
            | b"constexpr"
            | b"consteval"
            | b"constinit"
            | b"inline"
            | b"virtual"
            | b"explicit"
            | b"friend"
            | b"mutable"
            | b"typename"
            | b"struct"
            | b"class"
            | b"union"
            | b"enum"
            | b"typedef"
            | b"using"
            | b"extern"
            | b"register"
            | b"thread_local"
            | b"auto"
            | b"calldata"
            | b"memory"
            | b"storage"
            | b"payable"
            | b"view"
            | b"pure"
            | b"external"
            | b"internal"
            | b"indexed"
            | b"anonymous"
            | b"immutable"
            | b"constant"
            | b"override"
    )
}

fn is_std_wrapper_type(name: &[u8]) -> bool {
    matches!(
        name,
        b"Option"
            | b"Result"
            | b"Vec"
            | b"String"
            | b"Box"
            | b"Arc"
            | b"Rc"
            | b"Weak"
            | b"Cow"
            | b"Cell"
            | b"RefCell"
            | b"Mutex"
            | b"RwLock"
            | b"Pin"
            | b"PhantomData"
            | b"Path"
            | b"PathBuf"
            | b"OsStr"
            | b"OsString"
            | b"CStr"
            | b"CString"
            | b"HashMap"
            | b"HashSet"
            | b"BTreeMap"
            | b"BTreeSet"
            | b"VecDeque"
            | b"Formatter"
            | b"Duration"
            | b"Instant"
            | b"SystemTime"
            | b"File"
            | b"Promise"
            | b"Array"
            | b"ReadonlyArray"
            | b"Record"
            | b"Partial"
            | b"Required"
            | b"Readonly"
            | b"Pick"
            | b"Omit"
            | b"Exclude"
            | b"Extract"
            | b"NonNullable"
            | b"ReturnType"
            | b"Parameters"
            | b"Map"
            | b"Set"
            | b"WeakMap"
            | b"WeakSet"
            | b"Error"
            | b"TypeError"
            | b"RangeError"
            | b"Date"
            | b"RegExp"
            | b"Uint8Array"
            | b"Buffer"
            | b"React"
            | b"ReactNode"
            | b"ReactElement"
            | b"Optional"
            | b"Union"
            | b"Any"
            | b"List"
            | b"Dict"
            | b"Tuple"
            | b"Callable"
            | b"Sequence"
            | b"Iterable"
            | b"Iterator"
            | b"Mapping"
            | b"MutableMapping"
            | b"ClassVar"
            | b"Final"
            | b"Literal"
            | b"Annotated"
            | b"TypeVar"
            | b"Generic"
            | b"Protocol"
            | b"Object"
            | b"Integer"
            | b"Long"
            | b"Double"
            | b"Float"
            | b"Boolean"
            | b"Character"
            | b"Byte"
            | b"Short"
            | b"Void"
    )
}

pub(in crate::scan) fn is_non_call_keyword(lang: Lang, kw: &[u8]) -> bool {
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
                | b"func"
        ),
        Lang::Solidity => matches!(kw, b"require" | b"revert" | b"assert" | b"keccak256" | b"abi"),
        _ => false,
    }
}

/// Hybrid inline + hash set for shadowed local bindings (`<= 24` inline, `O(1)` spill).
pub(in crate::scan) struct LocalSet {
    small: [u64; 24],
    small_len: u8,
    big: Option<std::collections::HashSet<u64>>,
    overflowed: bool,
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

/// Collects parameter names from `(a: T, b: U = def)` or `(T a, U b)` into `locals`.
pub(in crate::scan) fn collect_param_locals(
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
            TKind::LParen | TKind::LBrack | TKind::LBrace | TKind::LAngle => depth += 1,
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

#[inline]
pub(in crate::scan) fn is_screaming_const(ident: &[u8]) -> bool {
    ident.len() >= 4
        && ident[0].is_ascii_uppercase()
        && ident.contains(&b'_')
        && ident.iter().all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !matches!(
            ident,
            b"TRUE"
                | b"FALSE"
                | b"NULL"
                | b"NONE"
                | b"TODO"
                | b"FIXME"
                | b"SELF"
                | b"FILE"
                | b"LINE"
        )
}

#[inline]
fn is_std_noise_type(q: &[u8]) -> bool {
    matches!(
        q,
        b"Option"
            | b"Result"
            | b"Ordering"
            | b"Cow"
            | b"Vec"
            | b"String"
            | b"Box"
            | b"Arc"
            | b"Rc"
            | b"Object"
            | b"Array"
            | b"Math"
            | b"JSON"
            | b"Promise"
            | b"Number"
            | b"Boolean"
            | b"System"
            | b"Console"
    )
}

pub(in crate::scan) fn emit_brace_enum_variants(
    ctx: &mut ExtractCtx<'_>,
    enum_scope: Span32,
    open_brace: usize,
    close_brace: usize,
    stop_at_semi: bool,
    base_flags: u8,
    in_test: bool,
) {
    let toks = &ctx.lex.toks;
    let end = close_brace.min(toks.len());
    let mut k = open_brace + 1;
    while k < end {
        if stop_at_semi && toks[k].kind == TKind::Semi {
            break;
        }
        while k < end {
            if matches!(toks[k].kind, TKind::Doc | TKind::Preproc) {
                k += 1;
            } else if toks[k].kind == TKind::Hash
                && k + 1 < end
                && toks[k + 1].kind == TKind::LBrack
                && let Some(cb) = ctx.lex.close_of(k + 1)
            {
                k = cb + 1;
            } else if toks[k].kind == TKind::At && k + 1 < end && toks[k + 1].kind == TKind::Ident {
                k += 2;
                if k < end
                    && toks[k].kind == TKind::LParen
                    && let Some(cp) = ctx.lex.close_of(k)
                {
                    k = cp + 1;
                }
            } else {
                break;
            }
        }
        if k >= end || (stop_at_semi && toks[k].kind == TKind::Semi) {
            break;
        }
        if toks[k].kind == TKind::Comma {
            k += 1;
            continue;
        }
        let v_idx = k;
        let mut q = k;
        let mut eq_idx: Option<usize> = None;
        while q < end
            && toks[q].kind != TKind::Comma
            && !(stop_at_semi && toks[q].kind == TKind::Semi)
        {
            if toks[q].kind == TKind::Eq && eq_idx.is_none() {
                eq_idx = Some(q);
            }
            if matches!(toks[q].kind, TKind::LParen | TKind::LBrace | TKind::LBrack)
                && let Some(cb) = ctx.lex.close_of(q)
                && cb < end
            {
                q = cb + 1;
                continue;
            }
            q += 1;
        }
        if toks[v_idx].kind == TKind::Ident {
            let vname = toks[v_idx].slice(ctx.src);
            if !vname.is_empty() && vname != b"_" {
                let v_decl = ctx.line(toks[v_idx].off);
                let last_tok = q.saturating_sub(1).max(v_idx);
                let v_end = ctx.line(toks[last_tok].off).max(v_decl);
                let sig_last = eq_idx.map_or(last_tok, |e| e.saturating_sub(1).max(v_idx));
                let sig_end = toks[sig_last].off + toks[sig_last].len as u32;
                ctx.emit_sym(
                    vname,
                    enum_scope,
                    toks[v_idx].off,
                    sig_end,
                    Span32::default(),
                    Span32::default(),
                    SymKind::Constant,
                    base_flags | SYM_FLAG_ENUM_VARIANT,
                    v_decl,
                    v_decl,
                    v_end,
                    in_test,
                );
            }
        }
        k = if q < end && toks[q].kind == TKind::Comma { q + 1 } else { q };
    }
}

#[inline]
pub(in crate::scan) fn scan_body_calls(
    ctx: &mut ExtractCtx<'_>,
    enclosing_sym: u32,
    open_brace: usize,
    close_brace: usize,
    in_test: bool,
    locals: &mut LocalSet,
) {
    scan_stmt_calls(ctx, enclosing_sym, open_brace + 1, close_brace, in_test, locals);
}

/// Scans an arbitrary token slice `[start_tok .. end_tok]` for call sites and shadowed locals.
pub(in crate::scan) fn scan_stmt_calls(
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
    let mut pending_local: Option<(u64, u32, u32)> = None;
    let mut group_depth = 0u32;
    while i < end {
        let t = toks[i];
        match t.kind {
            TKind::LParen | TKind::LBrack | TKind::LBrace => group_depth += 1,
            TKind::RParen | TKind::RBrack => group_depth = group_depth.saturating_sub(1),
            TKind::RBrace => {
                group_depth = group_depth.saturating_sub(1);
                if let Some((h, base_d, _)) = pending_local
                    && group_depth <= base_d
                {
                    locals.push(h);
                    pending_local = None;
                }
            }
            TKind::Semi => {
                if let Some((h, base_d, _)) = pending_local
                    && group_depth <= base_d
                {
                    locals.push(h);
                    pending_local = None;
                }
            }
            _ => {
                if let Some((h, base_d, pln)) = pending_local
                    && group_depth == base_d
                    && ctx.line(t.off) > pln
                    && i > start_tok
                    && !matches!(
                        toks[i - 1].kind,
                        TKind::Eq
                            | TKind::Dot
                            | TKind::Colon2
                            | TKind::Arrow
                            | TKind::Comma
                            | TKind::Colon
                    )
                    && !matches!(t.kind, TKind::Dot | TKind::Colon2 | TKind::Arrow)
                {
                    locals.push(h);
                    pending_local = None;
                }
            }
        }
        if t.kind == TKind::LAngle && matches!(ctx.lang, Lang::Tsx | Lang::JavaScript) {
            lang_ts_jvm::try_scan_jsx_opening_tag(ctx, i, end, enclosing_sym, in_test);
            i += 1;
            continue;
        }
        if t.kind == TKind::Hash
            && matches!(ctx.lang, Lang::TypeScript | Lang::Tsx | Lang::JavaScript)
            && i > 0
            && toks[i - 1].kind == TKind::Dot
            && i + 2 < end
            && toks[i + 1].kind == TKind::Ident
            && t.off + 1 == toks[i + 1].off
            && toks[i + 2].kind == TKind::LParen
        {
            let qual: &[u8] = if i >= 2 && toks[i - 2].kind == TKind::Ident {
                toks[i - 2].slice(ctx.src)
            } else {
                b""
            };
            let id_end = toks[i + 1].off as usize + toks[i + 1].len as usize;
            let hname = &ctx.src[t.off as usize..id_end];
            let ln = ctx.line(t.off);
            ctx.emit_ref(hname, qual, enclosing_sym, ln, RefKind::Call, in_test);
            i += 2;
            continue;
        }
        if t.kind == TKind::Ident {
            let ident = t.slice(ctx.src);
            if matches!(ident, b"let" | b"var")
                || (ident == b"const" && !matches!(ctx.lang, Lang::C | Lang::Cpp))
            {
                let mut v = i + 1;
                if v < end && toks[v].kind == TKind::Ident && toks[v].slice(ctx.src) == b"mut" {
                    v += 1;
                }
                if v < end && toks[v].kind == TKind::Ident {
                    let h = fnv1a_64(toks[v].slice(ctx.src));
                    let ln = ctx.line(toks[v].off);
                    if let Some((prev_h, _, _)) = pending_local.replace((h, group_depth, ln)) {
                        locals.push(prev_h);
                    }
                }
                i += 1;
                continue;
            }
            if ident == b"new"
                && matches!(
                    ctx.lang,
                    Lang::TypeScript
                        | Lang::Tsx
                        | Lang::JavaScript
                        | Lang::Java
                        | Lang::C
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
            let mut after = i + 1;
            let mut is_macro_bang = false;
            if ctx.lang == Lang::Rust && after < end && toks[after].kind == TKind::Bang {
                is_macro_bang = true;
                after += 1;
            } else if after + 1 < end
                && toks[after].kind == TKind::Colon2
                && toks[after + 1].kind == TKind::LAngle
            {
                after = skip_angles(toks, after + 1, (after + 130).min(end));
            } else if matches!(
                ctx.lang,
                Lang::TypeScript | Lang::Tsx | Lang::Java | Lang::C | Lang::Cpp | Lang::Go
            ) && after < end
                && toks[after].kind == TKind::LAngle
            {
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
            let has_member_op = i >= 2
                && ((toks[i - 1].kind == TKind::Dot && toks[i - 2].kind != TKind::Dot)
                    || toks[i - 1].kind == TKind::Colon2
                    || (toks[i - 1].kind == TKind::Arrow
                        && (toks[i - 1].flags & TOK_FLAG_FAT_ARROW) == 0));
            if is_call
                && (has_member_op
                    || (t.flags & TOK_FLAG_RAW_IDENT) != 0
                    || !is_non_call_keyword(ctx.lang, ident))
            {
                let mut self_buf = [0u8; 256];
                let (qual, unshadowed_path, extra_ref_flags) = if has_member_op
                    && toks[i - 2].kind == TKind::Ident
                {
                    let q = toks[i - 2].slice(ctx.src);
                    let is_static_path = toks[i - 1].kind == TKind::Colon2;
                    let is_rust_self = ctx.lang == Lang::Rust && q == b"Self";
                    let clean_q: &[u8] = if is_rust_self {
                        let sb = ctx.out.bytes_at(ctx.self_type);
                        let slen = sb.len().min(self_buf.len());
                        self_buf[..slen].copy_from_slice(&sb[..slen]);
                        &self_buf[..slen]
                    } else if matches!(
                        q,
                        b"self" | b"this" | b"super" | b"crate" | b"std" | b"core"
                    ) {
                        b""
                    } else {
                        q
                    };
                    if is_static_path
                        && !is_rust_self
                        && !clean_q.is_empty()
                        && clean_q[0].is_ascii_uppercase()
                    {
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
                    (b"" as &[u8], true, 0)
                } else {
                    (b"" as &[u8], false, 0)
                };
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
            } else if i >= 2
                && toks[i - 1].kind == TKind::Colon2
                && toks[i - 2].kind == TKind::Ident
                && !(i + 1 < end
                    && toks[i + 1].kind == TKind::Colon2
                    && toks.get(i + 2).map(|tk| tk.kind) != Some(TKind::LAngle))
            {
                // Static / enum-variant / associated-constant path `Type::Variant` or `Self::Variant`
                let q = toks[i - 2].slice(ctx.src);
                let is_rust_self = ctx.lang == Lang::Rust && q == b"Self";
                let mut self_buf = [0u8; 256];
                let clean_q: &[u8] = if is_rust_self {
                    let sb = ctx.out.bytes_at(ctx.self_type);
                    let slen = sb.len().min(self_buf.len());
                    self_buf[..slen].copy_from_slice(&sb[..slen]);
                    &self_buf[..slen]
                } else if q[0].is_ascii_uppercase() && !is_std_noise_type(q) {
                    q
                } else {
                    b""
                };
                if !clean_q.is_empty() {
                    if !is_rust_self {
                        let q_ln = ctx.line(toks[i - 2].off);
                        ctx.emit_ref(clean_q, b"", enclosing_sym, q_ln, RefKind::TypeRef, in_test);
                    }
                    let ln = ctx.line(t.off);
                    ctx.emit_ref_ex(
                        ident,
                        clean_q,
                        enclosing_sym,
                        ln,
                        RefKind::TypeRef,
                        in_test,
                        REF_FLAG_STATIC_PATH,
                    );
                }
            } else if i >= 2
                && matches!(
                    ctx.lang,
                    Lang::TypeScript
                        | Lang::Tsx
                        | Lang::JavaScript
                        | Lang::Java
                        | Lang::Solidity
                        | Lang::Go
                )
                && toks[i - 1].kind == TKind::Dot
                && toks[i - 2].kind == TKind::Ident
                && !(i + 1 < end && toks[i + 1].kind == TKind::Dot)
            {
                let q = toks[i - 2].slice(ctx.src);
                if q[0].is_ascii_uppercase() && !is_std_noise_type(q) {
                    let q_ln = ctx.line(toks[i - 2].off);
                    ctx.emit_ref(q, b"", enclosing_sym, q_ln, RefKind::TypeRef, in_test);
                    if ident[0].is_ascii_uppercase() {
                        let ln = ctx.line(t.off);
                        ctx.emit_ref_ex(
                            ident,
                            q,
                            enclosing_sym,
                            ln,
                            RefKind::TypeRef,
                            in_test,
                            REF_FLAG_STATIC_PATH,
                        );
                    }
                }
            } else if (matches!(ctx.lang, Lang::Rust | Lang::Go | Lang::Cpp)
                && ident[0].is_ascii_uppercase()
                && !is_std_noise_type(ident)
                && after < end
                && toks[after].kind == TKind::LBrace
                && !(i > start_tok
                    && toks[i - 1].kind == TKind::Ident
                    && matches!(
                        toks[i - 1].slice(ctx.src),
                        b"struct"
                            | b"enum"
                            | b"union"
                            | b"trait"
                            | b"impl"
                            | b"type"
                            | b"class"
                            | b"interface"
                            | b"mod"
                            | b"if"
                            | b"while"
                            | b"match"
                            | b"for"
                            | b"in"
                    )))
                || (is_screaming_const(ident)
                    && !(i > start_tok && matches!(toks[i - 1].kind, TKind::Dot | TKind::Colon2))
                    && !(i + 1 < end && toks[i + 1].kind == TKind::Eq && toks[i + 1].len == 1)
                    && !locals.contains(&fnv1a_64(ident)))
            {
                let ln = ctx.line(t.off);
                ctx.emit_ref(ident, b"", enclosing_sym, ln, RefKind::TypeRef, in_test);
            }
        }
        i += 1;
    }
}

pub(in crate::scan) fn extract_brace_lang(
    src: &[u8],
    lang: Lang,
    rel_slash: &str,
    scratch: &mut ScannerScratch,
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
        self_type: Span32::default(),
    };
    match lang {
        Lang::Rust => extract_rust(&mut ctx),
        Lang::Go => extract_go(&mut ctx),
        Lang::C | Lang::Cpp => lang_cpp::extract_c_cpp(&mut ctx),
        Lang::TypeScript | Lang::Tsx | Lang::JavaScript => lang_ts_jvm::extract_ts_js(&mut ctx),
        Lang::Java => lang_ts_jvm::extract_java(&mut ctx),
        Lang::Solidity => lang_ts_jvm::extract_solidity(&mut ctx),
        Lang::Python | Lang::Sql => {}
    }
}

// ==================== RUST EXTRACTOR ====================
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
        match toks[i].kind {
            TKind::Star => {
                let ms = ctx.out.push_bytes(sub_pfx.strip_suffix(b"::").unwrap_or(&sub_pfx));
                ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
            }
            TKind::Ident => {
                let s = toks[i].slice(ctx.src);
                // Only treat `self` as a leaf (`use foo::{self, self as bar}`) when NOT followed by `::`;
                // `{self::a::b::Foo}` advances into the `Colon2` prefix accumulator below!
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
                        ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
                        if is_pub && !alias.is_empty() && alias != b"_" {
                            ctx.emit_reexport(
                                alias,
                                leaf,
                                toks[start].off,
                                toks[end - 1].off + toks[end - 1].len as u32,
                                line,
                            );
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
                ctx.out.imports.push(ExtractedImport::new(ms, im));
                if is_pub && alias != b"_" {
                    ctx.emit_reexport(
                        alias,
                        s,
                        toks[start].off,
                        toks[end - 1].off + toks[end - 1].len as u32,
                        line,
                    );
                }
            }
            TKind::LBrace => {
                if let Some(cb) = ctx.lex.close_of(i) {
                    let mut seg_s = i + 1;
                    let mut k = i + 1;
                    while k <= cb {
                        if k == cb || toks[k].kind == TKind::Comma {
                            if seg_s < k {
                                parse_rust_use_sub(
                                    ctx,
                                    &sub_pfx,
                                    seg_s,
                                    k,
                                    is_pub,
                                    line,
                                    depth + 1,
                                );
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
            }
            _ => {}
        }
        i += 1;
    }
}

fn trim_byte_quotes(mut b: &[u8]) -> &[u8] {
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
    if b.len() >= 2 && matches!(b[0], b'"' | b'`' | b'\'') && b[b.len() - 1] == b[0] {
        &b[1..b.len() - 1]
    } else {
        b
    }
}

fn eval_cfg_pred_is_test(
    src: &[u8],
    lex: &LexScratch,
    start: usize,
    end: usize,
    depth: u8,
) -> bool {
    if depth > 8 || start >= end {
        return false;
    }
    let toks = &lex.toks;
    let mut s = start;
    while s < end && toks[s].kind == TKind::Doc {
        s += 1;
    }
    let mut e = end;
    while e > s && matches!(toks[e - 1].kind, TKind::Doc | TKind::Comma) {
        e -= 1;
    }
    if s >= e {
        return false;
    }
    if s + 1 == e && toks[s].kind == TKind::Ident {
        return matches!(toks[s].slice(src), b"test" | b"doctest");
    }
    if toks[s].kind == TKind::Ident
        && s + 1 < e
        && toks[s + 1].kind == TKind::LParen
        && lex.close_of(s + 1) == Some(e - 1)
    {
        let op = toks[s].slice(src);
        if op == b"not" {
            return false;
        }
        if matches!(op, b"all" | b"any") {
            let inner_s = s + 2;
            let inner_e = e - 1;
            let mut item_s = inner_s;
            let mut cur = inner_s;
            let mut saw_item = false;
            let mut all_items_test = true;
            while cur <= inner_e {
                if cur < inner_e
                    && matches!(toks[cur].kind, TKind::LParen | TKind::LBrack | TKind::LBrace)
                    && let Some(cp) = lex.close_of(cur)
                {
                    cur = (cp + 1).min(inner_e);
                    continue;
                }
                if cur == inner_e || toks[cur].kind == TKind::Comma {
                    if item_s < cur {
                        saw_item = true;
                        let sub = eval_cfg_pred_is_test(src, lex, item_s, cur, depth + 1);
                        if op == b"all" && sub {
                            return true;
                        }
                        if op == b"any" && !sub {
                            all_items_test = false;
                        }
                    }
                    item_s = cur + 1;
                }
                cur += 1;
            }
            return op == b"any" && saw_item && all_items_test;
        }
    }
    false
}

fn extract_rust_attr_meta(
    lex: &LexScratch,
    src: &[u8],
    open_b: usize,
    close_b: usize,
    meta: &mut PendingMeta,
    out: &mut ParsedUnit,
) {
    let toks = &lex.toks;
    if open_b + 1 >= close_b || toks[open_b + 1].kind != TKind::Ident {
        return;
    }
    let name = toks[open_b + 1].slice(src);
    if name == b"cfg" {
        if open_b + 2 < close_b
            && toks[open_b + 2].kind == TKind::LParen
            && let Some(cp) = lex.close_of(open_b + 2)
            && eval_cfg_pred_is_test(src, lex, open_b + 3, cp.min(close_b), 0)
        {
            meta.cfg_test = true;
        }
    } else if matches!(name, b"get" | b"post" | b"put" | b"delete" | b"patch" | b"route") {
        for t in &toks[open_b + 2..close_b] {
            if t.kind == TKind::Str {
                meta.route = push_http_route(name, trim_byte_quotes(t.slice(src)), out);
                break;
            }
        }
    } else {
        let mut seg_end = open_b + 1;
        while seg_end + 2 < close_b
            && toks[seg_end + 1].kind == TKind::Colon2
            && toks[seg_end + 2].kind == TKind::Ident
        {
            seg_end += 2;
        }
        let last_seg = toks[seg_end].slice(src);
        let at_attr_end_or_args =
            seg_end + 1 >= close_b || matches!(toks[seg_end + 1].kind, TKind::LParen | TKind::Eq);
        if at_attr_end_or_args && matches!(last_seg, b"test" | b"rstest") {
            meta.test_fn = true;
        }
    }
}

fn extract_rust(ctx: &mut ExtractCtx<'_>) {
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
        let in_test_scope = scopes.last().is_some_and(|s| s.is_test_mod);
        let inherited_exported = scopes.last().is_some_and(|s| s.members_exported);
        let is_in_type_body = scopes.last().is_some_and(|s| s.is_type_body);
        let cur_scope = scopes.last().map(|s| s.name).unwrap_or_default();
        let cur_type_scope =
            scopes.iter().rev().find(|s| s.is_type_body).map(|s| s.name).unwrap_or_default();
        ctx.self_type = cur_type_scope;

        let t = toks[i];
        match t.kind {
            TKind::Doc => {
                let sl = t.slice(ctx.src);
                if !sl.starts_with(b"//!") && !sl.starts_with(b"/*!") {
                    let ln = ctx.line(t.off);
                    meta.note_doc(t, ln);
                }
                i += 1;
            }
            TKind::Hash => {
                let is_inner = i + 1 < n && toks[i + 1].kind == TKind::Bang;
                let brk_idx = if is_inner { i + 2 } else { i + 1 };
                if brk_idx < n
                    && toks[brk_idx].kind == TKind::LBrack
                    && let Some(close_b) = ctx.lex.close_of(brk_idx)
                {
                    if !is_inner {
                        let ln = ctx.line(t.off);
                        meta.note_attr(ln);
                        extract_rust_attr_meta(
                            ctx.lex, ctx.src, brk_idx, close_b, &mut meta, ctx.out,
                        );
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
                                if toks[kw_idx + 1..cp].iter().any(|tk| {
                                    tk.kind == TKind::Ident
                                        && (tk.flags & TOK_FLAG_RAW_IDENT) == 0
                                        && tk.slice(ctx.src) == b"self"
                                }) {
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
                            let mut probe = kw_idx + 1;
                            while probe < n
                                && toks[probe].kind == TKind::Ident
                                && (toks[probe].flags & TOK_FLAG_RAW_IDENT) == 0
                            {
                                match toks[probe].slice(ctx.src) {
                                    b"unsafe" | b"async" => probe += 1,
                                    b"extern" => {
                                        probe += 1;
                                        if probe < n && toks[probe].kind == TKind::Str {
                                            probe += 1;
                                        }
                                    }
                                    _ => break,
                                }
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
                    meta.clear();
                    i = kw_idx.max(i + 1);
                    continue;
                }

                let kw = toks[kw_idx].slice(ctx.src);
                let decl_line = ctx.line(toks[kw_idx].off);
                let attr_line = meta.attr_or(decl_line);
                let mut base_flags =
                    if is_pub || inherited_exported { SYM_FLAG_EXPORTED } else { 0 };
                if is_async {
                    base_flags |= SYM_FLAG_ASYNC;
                }
                if meta.cfg_test || meta.test_fn {
                    base_flags |= SYM_FLAG_TEST;
                }

                match kw {
                    b"use" => {
                        let semi = skip_to_semi(ctx.lex, kw_idx + 1, n);
                        parse_rust_use_sub(ctx, b"", kw_idx + 1, semi, is_pub, decl_line, 0);
                        meta.clear();
                        i = (semi + 1).min(n);
                    }
                    b"mod" if kw_idx + 1 < n && toks[kw_idx + 1].kind == TKind::Ident => {
                        let mname = toks[kw_idx + 1].slice(ctx.src);
                        let is_test_m = meta.cfg_test || mname == b"tests" || mname == b"test";
                        let name_end = toks[kw_idx + 1].off + toks[kw_idx + 1].len as u32;
                        if kw_idx + 2 < n && toks[kw_idx + 2].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(kw_idx + 2).unwrap_or(kw_idx + 2);
                            let end_ln = ctx.line(toks[cb].off);
                            let m_sp = ctx.out.push_bytes(mname);
                            ctx.emit_sym(
                                mname,
                                cur_scope,
                                sig_start_off,
                                name_end,
                                meta.doc,
                                Span32::default(),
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
                            let ms = ctx.out.push_bytes(mname);
                            ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
                            ctx.emit_sym(
                                mname,
                                cur_scope,
                                sig_start_off,
                                name_end,
                                meta.doc,
                                Span32::default(),
                                SymKind::Module,
                                base_flags,
                                attr_line,
                                decl_line,
                                decl_line,
                                in_test_scope,
                            );
                            i = kw_idx + 2;
                        }
                        meta.clear();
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
                        let mut enum_body: Option<(usize, usize)> = None;
                        if p < n && toks[p].kind == TKind::LBrace {
                            let cb = ctx.lex.close_of(p).unwrap_or(p);
                            end_ln = ctx.line(toks[cb].off);
                            if kind == SymKind::Trait {
                                let sp = ctx.out.push_bytes(tname);
                                scopes.push(ScopeFrame {
                                    close_tok: cb,
                                    name: sp,
                                    is_test_mod: in_test_scope || meta.cfg_test,
                                    is_type_body: true,
                                    members_exported: is_pub || inherited_exported,
                                });
                                next_i = p + 1;
                            } else {
                                if kind == SymKind::Enum {
                                    enum_body = Some((p, cb));
                                }
                                next_i = cb + 1;
                            }
                        }
                        let in_test_ty = in_test_scope || meta.cfg_test;
                        let ty_sym_id = ctx.emit_sym(
                            tname,
                            cur_scope,
                            sig_start_off,
                            sig_end,
                            meta.doc,
                            meta.route,
                            kind,
                            base_flags,
                            attr_line,
                            decl_line,
                            end_ln,
                            in_test_ty,
                        );
                        if matches!(kind, SymKind::Struct | SymKind::Union) {
                            ctx.emit_pascal_type_refs(
                                kw_idx + 2,
                                next_i.min(n),
                                ty_sym_id,
                                tname,
                                false,
                                in_test_ty,
                            );
                        }
                        if let Some((ob, cb)) = enum_body {
                            let esp = ctx.out.push_bytes(tname);
                            emit_brace_enum_variants(
                                ctx,
                                esp,
                                ob,
                                cb,
                                false,
                                SYM_FLAG_EXPORTED | (base_flags & SYM_FLAG_TEST),
                                in_test_ty,
                            );
                            ctx.emit_pascal_type_refs(
                                ob + 1,
                                cb,
                                ty_sym_id,
                                tname,
                                true,
                                in_test_ty,
                            );
                        }
                        meta.clear();
                        i = next_i.min(n);
                    }
                    b"impl" => {
                        let mut p = kw_idx + 1;
                        if p < n && toks[p].kind == TKind::LAngle {
                            let mut gd = 1u32;
                            p += 1;
                            while p < n && gd > 0 {
                                match toks[p].kind {
                                    TKind::LAngle => gd += 1,
                                    TKind::RAngle => gd -= 1,
                                    TKind::LParen | TKind::LBrack | TKind::LBrace => {
                                        if let Some(cb) = ctx.lex.close_of(p) {
                                            p = cb + 1;
                                            continue;
                                        }
                                    }
                                    TKind::Semi => break,
                                    _ => {}
                                }
                                p += 1;
                            }
                        }
                        let mut first_ident: &[u8] = b"";
                        let mut for_type_ident: &[u8] = b"";
                        let mut saw_for = false;
                        let mut in_where = false;
                        let mut ad = 0u32;
                        let mut pd = 0u32;
                        while p < n {
                            match toks[p].kind {
                                TKind::LBrace | TKind::Semi if ad == 0 && pd == 0 => break,
                                TKind::LBrace => {
                                    if let Some(cb) = ctx.lex.close_of(p) {
                                        p = cb + 1;
                                        continue;
                                    }
                                }
                                TKind::LParen | TKind::LBrack => {
                                    if let Some(cp) = ctx.lex.close_of(p) {
                                        p = cp + 1;
                                        continue;
                                    }
                                    pd += 1;
                                }
                                TKind::RParen | TKind::RBrack => pd = pd.saturating_sub(1),
                                TKind::LAngle => ad += 1,
                                TKind::RAngle => ad = ad.saturating_sub(1),
                                TKind::Ident if ad == 0 && pd == 0 && !in_where => {
                                    match toks[p].slice(ctx.src) {
                                        b"where" => in_where = true,
                                        b"for"
                                            if toks.get(p + 1).map(|t| t.kind)
                                                != Some(TKind::LAngle) =>
                                        {
                                            saw_for = true;
                                        }
                                        b"for" => {}
                                        s if !saw_for => first_ident = s,
                                        s => for_type_ident = s,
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
                                    in_test_scope || meta.cfg_test,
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
                                is_test_mod: in_test_scope || meta.cfg_test,
                                is_type_body: true,
                                members_exported: saw_for,
                            });
                            i = p + 1;
                        } else {
                            i = (p + 1).min(n);
                        }
                        meta.clear();
                    }
                    b"fn" if kw_idx + 1 < n && toks[kw_idx + 1].kind == TKind::Ident => {
                        let fname = toks[kw_idx + 1].slice(ctx.src);
                        let kind =
                            if is_in_type_body { SymKind::Method } else { SymKind::Function };
                        let (p, params) = scan_params_to_body(ctx.lex, kw_idx + 2);
                        let last_sig = (p - 1).max(kw_idx + 1);
                        let sig_end = toks[last_sig].off + toks[last_sig].len as u32;
                        let in_test = in_test_scope || meta.cfg_test || meta.test_fn;
                        i = ctx.emit_callable(
                            fname,
                            cur_scope,
                            sig_start_off,
                            sig_end,
                            &mut meta,
                            kind,
                            base_flags,
                            attr_line,
                            decl_line,
                            decl_line,
                            p,
                            params,
                            in_test,
                            &mut locals,
                        );
                    }
                    b"type" | b"const" | b"static"
                        if kw_idx + 1 < n && toks[kw_idx + 1].kind == TKind::Ident =>
                    {
                        let name_idx = if kw == b"static"
                            && (toks[kw_idx + 1].flags & TOK_FLAG_RAW_IDENT) == 0
                            && toks[kw_idx + 1].slice(ctx.src) == b"mut"
                            && kw_idx + 2 < n
                            && toks[kw_idx + 2].kind == TKind::Ident
                        {
                            kw_idx + 2
                        } else {
                            kw_idx + 1
                        };
                        let cname = toks[name_idx].slice(ctx.src);
                        let kind =
                            if kw == b"type" { SymKind::TypeAlias } else { SymKind::Constant };
                        let mut p = name_idx + 1;
                        let mut sig_end = toks[name_idx].off + toks[name_idx].len as u32;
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
                        let semi = skip_to_semi(ctx.lex, p, n);
                        let end_ln = if semi < n { ctx.line(toks[semi].off) } else { decl_line };
                        let in_test_const = in_test_scope || meta.cfg_test;
                        let const_sym_id = if cname != b"_" {
                            ctx.emit_sym(
                                cname,
                                cur_scope,
                                sig_start_off,
                                sig_end,
                                meta.doc,
                                Span32::default(),
                                kind,
                                base_flags,
                                attr_line,
                                decl_line,
                                end_ln,
                                in_test_const,
                            )
                        } else {
                            u32::MAX
                        };
                        if kind == SymKind::TypeAlias && name_idx + 1 < semi {
                            ctx.emit_pascal_type_refs(
                                name_idx + 1,
                                semi,
                                const_sym_id,
                                cname,
                                false,
                                in_test_const,
                            );
                        } else if kind == SymKind::Constant && name_idx + 1 < p {
                            ctx.emit_pascal_type_refs(
                                name_idx + 1,
                                p,
                                const_sym_id,
                                cname,
                                false,
                                in_test_const,
                            );
                        }
                        if p < semi {
                            locals.clear();
                            scan_body_calls(ctx, const_sym_id, p, semi, in_test_const, &mut locals);
                        }
                        meta.clear();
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
                            meta.doc,
                            Span32::default(),
                            SymKind::Macro,
                            SYM_FLAG_EXPORTED,
                            attr_line,
                            decl_line,
                            end_ln,
                            in_test_scope || meta.cfg_test,
                        );
                        meta.clear();
                        i = next_i.min(n);
                    }
                    _ => {
                        meta.clear();
                        i = kw_idx + 1;
                    }
                }
            }
            _ => {
                if t.kind != TKind::Semi {
                    meta.clear();
                }
                i += 1;
            }
        }
    }
}

// ==================== GO EXTRACTOR ====================
#[inline]
fn is_go_exported(name: &[u8]) -> bool {
    name.first().is_some_and(|b| b.is_ascii_uppercase())
}

fn parse_go_type_spec(
    ctx: &mut ExtractCtx<'_>,
    name_idx: usize,
    limit: usize,
    sig_start: u32,
    meta: &mut PendingMeta,
) -> usize {
    let toks = &ctx.lex.toks;
    let tname = toks[name_idx].slice(ctx.src);
    let decl_ln = ctx.line(toks[name_idx].off);
    let attr_ln = meta.attr_or(decl_ln);
    let mut p = name_idx + 1;
    if p < limit
        && toks[p].kind == TKind::LBrack
        && let Some(cb) = ctx.lex.close_of(p)
        && cb < limit
    {
        p = cb + 1;
    }
    if p < limit && toks[p].kind == TKind::Eq {
        p += 1;
    }
    let kw2 = if p < limit && toks[p].kind == TKind::Ident { toks[p].slice(ctx.src) } else { b"" };
    let kind = match kw2 {
        b"struct" => SymKind::Struct,
        b"interface" => SymKind::Interface,
        _ => SymKind::TypeAlias,
    };
    let mut end_ln = decl_ln;
    let mut sig_end = toks[name_idx].off + toks[name_idx].len as u32;
    let mut next_pos = p;
    if matches!(kind, SymKind::Struct | SymKind::Interface)
        && p + 1 < limit
        && toks[p + 1].kind == TKind::LBrace
    {
        sig_end = toks[p].off + toks[p].len as u32;
        let cb = ctx.lex.close_of(p + 1).unwrap_or(p + 1);
        end_ln = ctx.line(toks[cb].off);
        next_pos = cb + 1;
    } else {
        while next_pos < limit
            && toks[next_pos].kind != TKind::Semi
            && ctx.line(toks[next_pos].off) == decl_ln
        {
            if matches!(toks[next_pos].kind, TKind::LParen | TKind::LBrace | TKind::LBrack)
                && let Some(cb) = ctx.lex.close_of(next_pos)
                && cb < limit
            {
                next_pos = cb + 1;
                continue;
            }
            next_pos += 1;
        }
    }
    let go_sym_id = ctx.emit_sym(
        tname,
        Span32::default(),
        sig_start,
        sig_end,
        meta.doc,
        Span32::default(),
        kind,
        if is_go_exported(tname) { SYM_FLAG_EXPORTED } else { 0 },
        attr_ln,
        decl_ln,
        end_ln,
        false,
    );
    ctx.emit_pascal_type_refs(
        (p + 1).min(limit),
        next_pos.min(limit),
        go_sym_id,
        tname,
        false,
        false,
    );
    meta.clear();
    next_pos.max(name_idx + 1).min(limit)
}

fn extract_go(ctx: &mut ExtractCtx<'_>) {
    let toks = &ctx.lex.toks;
    let n = toks.len();
    let mut meta = PendingMeta::default();
    let mut locals = LocalSet::new();
    let mut i = 0usize;

    while i < n {
        let t = toks[i];
        match t.kind {
            TKind::LBrace => {
                meta.clear();
                i = ctx.lex.close_of(i).map_or(i + 1, |cb| cb + 1);
            }
            TKind::Doc => {
                let ln = ctx.line(t.off);
                meta.note_doc(t, ln);
                i += 1;
            }
            TKind::Ident => {
                let kw = t.slice(ctx.src);
                let decl_line = ctx.line(t.off);
                let attr_line = meta.attr_or(decl_line);
                match kw {
                    b"import" => {
                        if i + 1 < n && toks[i + 1].kind == TKind::LParen {
                            if let Some(cp) = ctx.lex.close_of(i + 1) {
                                for tk in &toks[i + 2..cp.min(n)] {
                                    if tk.kind == TKind::Str {
                                        let ms =
                                            ctx.out.push_bytes(trim_byte_quotes(tk.slice(ctx.src)));
                                        ctx.out
                                            .imports
                                            .push(ExtractedImport::new(ms, Span32::default()));
                                    }
                                }
                                i = (cp + 1).min(n);
                            } else {
                                i = (i + 2).min(n);
                            }
                        } else {
                            let str_idx = if i + 1 < n && toks[i + 1].kind == TKind::Str {
                                Some(i + 1)
                            } else if i + 2 < n && toks[i + 2].kind == TKind::Str {
                                Some(i + 2)
                            } else {
                                None
                            };
                            if let Some(si) = str_idx {
                                let ms =
                                    ctx.out.push_bytes(trim_byte_quotes(toks[si].slice(ctx.src)));
                                ctx.out.imports.push(ExtractedImport::new(ms, Span32::default()));
                                i = si + 1;
                            } else {
                                i += 1;
                            }
                        }
                        meta.clear();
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
                            let mut params = None;
                            let mut last_line = decl_line;
                            while q < n && !matches!(toks[q].kind, TKind::LBrace | TKind::Semi) {
                                let q_line = ctx.line(toks[q].off);
                                if params.is_some()
                                    && q_line > last_line
                                    && q > p + 1
                                    && toks[q - 1].kind != TKind::Comma
                                {
                                    break;
                                }
                                if toks[q].kind == TKind::LParen
                                    && let Some(cp) = ctx.lex.close_of(q)
                                {
                                    if params.is_none() {
                                        params = Some((q, cp));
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
                            let last_sig = (q - 1).max(p);
                            let sig_end = toks[last_sig].off + toks[last_sig].len as u32;
                            let is_test = fname.starts_with(b"Test")
                                || fname.starts_with(b"Benchmark")
                                || fname.starts_with(b"Fuzz")
                                || fname.starts_with(b"Example");
                            let flags = (if is_go_exported(fname) { SYM_FLAG_EXPORTED } else { 0 })
                                | (if is_test { SYM_FLAG_TEST } else { 0 });
                            i = ctx.emit_callable(
                                fname,
                                recv_scope,
                                t.off,
                                sig_end,
                                &mut meta,
                                if recv_scope.len > 0 {
                                    SymKind::Method
                                } else {
                                    SymKind::Function
                                },
                                flags,
                                attr_line,
                                decl_line,
                                decl_line,
                                q,
                                params,
                                is_test,
                                &mut locals,
                            );
                        } else if p < n && toks[p].kind == TKind::LParen {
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
                                if toks[q].kind == TKind::Ident
                                    && matches!(toks[q].slice(ctx.src), b"interface" | b"struct")
                                    && q + 1 < lim
                                    && toks[q + 1].kind == TKind::LBrace
                                    && let Some(cb) = ctx.lex.close_of(q + 1)
                                {
                                    base_ln = ctx.line(toks[cb].off);
                                    q = cb + 1;
                                    continue;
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
                            meta.clear();
                        } else {
                            meta.clear();
                            i = p + 1;
                        }
                    }
                    b"type" => {
                        if i + 1 < n && toks[i + 1].kind == TKind::Ident {
                            i = parse_go_type_spec(ctx, i + 1, n, t.off, &mut meta);
                        } else if i + 1 < n
                            && toks[i + 1].kind == TKind::LParen
                            && let Some(cp) = ctx.lex.close_of(i + 1)
                        {
                            let mut g = i + 2;
                            let mut g_meta = PendingMeta::default();
                            while g < cp {
                                match toks[g].kind {
                                    TKind::Doc => {
                                        let ln = ctx.line(toks[g].off);
                                        g_meta.note_doc(toks[g], ln);
                                        g += 1;
                                    }
                                    TKind::Semi => {
                                        g_meta.clear();
                                        g += 1;
                                    }
                                    TKind::Ident => {
                                        g = parse_go_type_spec(
                                            ctx,
                                            g,
                                            cp,
                                            toks[g].off,
                                            &mut g_meta,
                                        );
                                    }
                                    _ => g += 1,
                                }
                            }
                            meta.clear();
                            i = cp + 1;
                        } else {
                            meta.clear();
                            i += 1;
                        }
                    }
                    b"const" | b"var" => {
                        if i + 1 < n && toks[i + 1].kind == TKind::Ident {
                            i = parse_go_value_spec(
                                ctx,
                                i + 1,
                                n,
                                Some(t.off),
                                &mut meta,
                                &mut locals,
                            );
                        } else if i + 1 < n
                            && toks[i + 1].kind == TKind::LParen
                            && let Some(cp) = ctx.lex.close_of(i + 1)
                        {
                            let mut g = i + 2;
                            let mut g_meta = PendingMeta::default();
                            while g < cp {
                                match toks[g].kind {
                                    TKind::Doc => {
                                        let ln = ctx.line(toks[g].off);
                                        g_meta.note_doc(toks[g], ln);
                                        g += 1;
                                    }
                                    TKind::Semi => {
                                        g_meta.clear();
                                        g += 1;
                                    }
                                    TKind::Ident => {
                                        g = parse_go_value_spec(
                                            ctx,
                                            g,
                                            cp,
                                            None,
                                            &mut g_meta,
                                            &mut locals,
                                        );
                                    }
                                    _ => g += 1,
                                }
                            }
                            i = cp + 1;
                        } else {
                            i += 1;
                        }
                        meta.clear();
                    }
                    _ => {
                        meta.clear();
                        i += 1;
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

#[inline]
fn go_tok_inserts_semi(tok: Tok, src: &[u8]) -> bool {
    match tok.kind {
        TKind::Ident | TKind::Str | TKind::RParen | TKind::RBrack | TKind::RBrace => true,
        TKind::Other => {
            (tok.flags & TOK_FLAG_EXPR_END) != 0 || matches!(tok.slice(src), b"++" | b"--")
        }
        _ => false,
    }
}

fn parse_go_value_spec(
    ctx: &mut ExtractCtx<'_>,
    first_ident_idx: usize,
    limit: usize,
    kw_sig_start: Option<u32>,
    meta: &mut PendingMeta,
    locals: &mut LocalSet,
) -> usize {
    let lex = ctx.lex;
    let src = ctx.src;
    let toks = &lex.toks;
    let lim = limit.min(toks.len());
    let mut lhs_idxs = [0usize; 16];
    let mut lhs_cnt = 1usize;
    lhs_idxs[0] = first_ident_idx;
    let mut g = first_ident_idx;
    while g + 2 < lim && toks[g + 1].kind == TKind::Comma && toks[g + 2].kind == TKind::Ident {
        if lhs_cnt < lhs_idxs.len() {
            lhs_idxs[lhs_cnt] = g + 2;
            lhs_cnt += 1;
        }
        g += 2;
    }
    let last_lhs = g;
    let decl_ln = ctx.line(toks[first_ident_idx].off);
    let attr_ln = meta.attr_or(decl_ln);
    let mut cur_ln = ctx.line(toks[last_lhs].off);
    let mut prev_tok = toks[last_lhs];
    let mut eq_idx: Option<usize> = None;
    g += 1;
    while g < lim && toks[g].kind != TKind::Semi {
        if toks[g].kind == TKind::Doc {
            g += 1;
            continue;
        }
        let tok_ln = ctx.line(toks[g].off);
        if tok_ln > cur_ln && go_tok_inserts_semi(prev_tok, src) {
            break;
        }
        if eq_idx.is_none() && toks[g].kind == TKind::Eq {
            eq_idx = Some(g);
        }
        if matches!(toks[g].kind, TKind::LParen | TKind::LBrace | TKind::LBrack)
            && let Some(cb) = lex.close_of(g)
            && cb < lim
        {
            cur_ln = ctx.line(toks[cb].off + toks[cb].len.saturating_sub(1) as u32);
            prev_tok = toks[cb];
            g = cb + 1;
            continue;
        }
        cur_ln = ctx.line(toks[g].off + toks[g].len.saturating_sub(1) as u32);
        prev_tok = toks[g];
        g += 1;
    }
    let end_ln = cur_ln.max(decl_ln);
    let sig_last = eq_idx.map_or(g.saturating_sub(1), |e| e.saturating_sub(1)).max(last_lhs);
    let sig_end = toks[sig_last].off + toks[sig_last].len as u32;
    let mut first_sym_id = u32::MAX;
    for &idx in &lhs_idxs[..lhs_cnt] {
        let cname = toks[idx].slice(src);
        if cname == b"_" {
            continue;
        }
        let sig_start = kw_sig_start.unwrap_or(toks[first_ident_idx].off);
        let id = ctx.emit_sym(
            cname,
            Span32::default(),
            sig_start,
            sig_end,
            meta.doc,
            Span32::default(),
            SymKind::Constant,
            if is_go_exported(cname) { SYM_FLAG_EXPORTED } else { 0 },
            attr_ln,
            decl_ln,
            end_ln,
            false,
        );
        if first_sym_id == u32::MAX {
            first_sym_id = id;
        }
    }
    meta.clear();
    if let Some(eq_i) = eq_idx
        && eq_i + 1 < g
    {
        locals.clear();
        let mut fp = eq_i + 1;
        while fp + 1 < g {
            if toks[fp].kind == TKind::Ident
                && toks[fp].slice(src) == b"func"
                && toks[fp + 1].kind == TKind::LParen
                && let Some(cp) = lex.close_of(fp + 1)
            {
                collect_param_locals(src, toks, fp + 1, cp, locals);
                fp = cp + 1;
                continue;
            }
            fp += 1;
        }
        scan_stmt_calls(ctx, first_sym_id, eq_i + 1, g, false, locals);
    }
    if g < lim && toks[g].kind == TKind::Semi { g + 1 } else { g }
}
