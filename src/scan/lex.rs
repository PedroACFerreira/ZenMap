//! SIMD-accelerated, language-aware structural lexer with `O(1)` paired bracket/indent jumps.

use crate::{
    model::Lang,
    scan::eq_any_icase,
    simd::{
        SimdTier, find_byte1, find_byte2, find_byte3, is_ident_cont, is_ident_start,
        is_ident_start_no_dollar, skip_all_ws, skip_ident_cont, skip_ident_cont_no_dollar,
    },
};

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TKind {
    Ident = 1,
    LBrace = 2,
    RBrace = 3,
    LParen = 4,
    RParen = 5,
    LBrack = 6,
    RBrack = 7,
    LAngle = 8,
    RAngle = 9,
    Semi = 10,
    Colon2 = 11,
    Colon = 12,
    Dot = 13,
    Comma = 14,
    Arrow = 15, // -> or =>
    Bang = 16,
    Hash = 17,
    At = 18,
    Eq = 19,
    Str = 20,
    Doc = 21,
    Star = 22,
    Newline = 23,    // Emitted for Python logical line endings
    Preproc = 24,    // C/C++ #include / #define token
    DollarBody = 25, // SQL $$...$$ body slice
    Other = 26,
}

pub(crate) const TOK_FLAG_FAT_ARROW: u8 = 1 << 0; // `=>` vs `->`
pub(in crate::scan) const TOK_FLAG_EXPR_END: u8 = 1 << 2; // Numeric/postfix expr end (prevents `1/a` mislexing as JS regex)
pub(crate) const TOK_FLAG_RAW_IDENT: u8 = 1 << 3; // Rust `r#ident` raw identifier
const TOK_FLAG_CTRL_PAREN: u8 = 1 << 4; // JS/TS `( ... )` header of `if`/`while`/`for`/`with`/`catch`

#[derive(Clone, Copy, Debug)]
struct PpFrame {
    saved_len: usize,
    min_len: usize,
    undo_start: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Tok {
    pub off: u32,
    pub len: u16,
    pub kind: TKind,
    pub flags: u8,
}

impl Tok {
    #[inline(always)]
    pub fn slice<'a>(&self, src: &'a [u8]) -> &'a [u8] {
        let s = self.off as usize;
        &src[s..s + self.len as usize]
    }
}

pub(crate) struct LexScratch {
    pub toks: Vec<Tok>,
    pair: Vec<u32>,
    /// Full `(start, end)` byte spans for SQL `DollarBody` tokens.
    pub dollar_spans: Vec<(u32, u32)>,
    open_stack: Vec<(TKind, u32)>,
    open_counts: [u32; 3], // [LBrace, LParen, LBrack] live counts in `open_stack` (`O(N)` worst-case!)
    pp_stack: Vec<PpFrame>, // C/C++ #ifdef saved `open_stack` frames + undo slices
    pp_undo: Vec<(usize, TKind, u32)>,
    tpl_stack: Vec<usize>, // JS/TS `${` template saved brace depths
    indent_stack: Vec<u32>,
}

impl LexScratch {
    pub fn new() -> Self {
        Self {
            toks: Vec::with_capacity(8192),
            pair: Vec::with_capacity(8192),
            dollar_spans: Vec::new(),
            open_stack: Vec::with_capacity(128),
            open_counts: [0; 3],
            pp_stack: Vec::with_capacity(16),
            pp_undo: Vec::with_capacity(16),
            tpl_stack: Vec::with_capacity(16),
            indent_stack: Vec::with_capacity(32),
        }
    }

    /// Zero-allocation constructor for rarely used nested sub-lexers (e.g. SQL `$$` bodies).
    pub const fn new_empty() -> Self {
        Self {
            toks: Vec::new(),
            pair: Vec::new(),
            dollar_spans: Vec::new(),
            open_stack: Vec::new(),
            open_counts: [0; 3],
            pp_stack: Vec::new(),
            pp_undo: Vec::new(),
            tpl_stack: Vec::new(),
            indent_stack: Vec::new(),
        }
    }

    #[inline(always)]
    fn last_code_tok(&self) -> Option<Tok> {
        self.toks.iter().rev().find(|t| t.kind != TKind::Doc).copied()
    }

    #[inline(always)]
    fn slot_of(k: TKind) -> usize {
        match k {
            TKind::LBrace | TKind::RBrace => 0,
            TKind::LParen | TKind::RParen => 1,
            _ => 2,
        }
    }

    #[inline(always)]
    fn truncate_open_raw(&mut self, new_len: usize) {
        while self.open_stack.len() > new_len {
            if let Some((k, _)) = self.open_stack.pop() {
                self.open_counts[Self::slot_of(k)] -= 1;
            }
        }
    }

    #[inline(always)]
    fn truncate_open(&mut self, new_len: usize) {
        while self.open_stack.len() > new_len {
            if let Some((k, tok_idx)) = self.open_stack.pop() {
                let depth = self.open_stack.len();
                self.open_counts[Self::slot_of(k)] -= 1;
                if let Some(top) = self.pp_stack.last_mut()
                    && depth < top.min_len
                {
                    top.min_len = depth;
                    self.pp_undo.push((depth, k, tok_idx));
                }
            }
        }
    }

    #[inline]
    fn pp_push(&mut self) {
        let cur = self.open_stack.len();
        self.pp_stack.push(PpFrame {
            saved_len: cur,
            min_len: cur,
            undo_start: self.pp_undo.len(),
        });
    }

    #[inline]
    fn pp_else_or_elif(&mut self) {
        let Some(&top) = self.pp_stack.last() else {
            return;
        };
        self.truncate_open_raw(top.min_len);
        for i in (top.undo_start..self.pp_undo.len()).rev() {
            let (_, k, tok_idx) = self.pp_undo[i];
            self.open_stack.push((k, tok_idx));
            self.open_counts[Self::slot_of(k)] += 1;
        }
        self.pp_undo.truncate(top.undo_start);
        if let Some(last) = self.pp_stack.last_mut() {
            last.min_len = top.saved_len;
        }
    }

    #[inline]
    fn pp_endif(&mut self) {
        let Some(frame) = self.pp_stack.pop() else {
            return;
        };
        if let Some(parent) = self.pp_stack.last_mut()
            && frame.min_len < parent.min_len
        {
            let p_min = parent.min_len;
            let mut write = frame.undo_start;
            for read in frame.undo_start..self.pp_undo.len() {
                if self.pp_undo[read].0 < p_min {
                    self.pp_undo[write] = self.pp_undo[read];
                    write += 1;
                }
            }
            self.pp_undo.truncate(write);
            parent.min_len = frame.min_len;
        } else {
            self.pp_undo.truncate(frame.undo_start);
        }
    }

    #[inline(always)]
    fn push(&mut self, off: usize, len: usize, kind: TKind, flags: u8) -> u32 {
        let idx = self.toks.len() as u32;
        self.toks.push(Tok {
            off: off as u32,
            len: len.min(u16::MAX as usize) as u16,
            kind,
            flags,
        });
        self.pair.push(u32::MAX);
        match kind {
            TKind::LBrace | TKind::LParen | TKind::LBrack => {
                self.open_stack.push((kind, idx));
                self.open_counts[Self::slot_of(kind)] += 1;
            }
            TKind::RBrace | TKind::RParen | TKind::RBrack => {
                let want = match kind {
                    TKind::RBrace => TKind::LBrace,
                    TKind::RParen => TKind::LParen,
                    _ => TKind::LBrack,
                };
                if self.open_counts[Self::slot_of(want)] > 0
                    && let Some(pos) = self.open_stack.iter().rposition(|&(k, _)| k == want)
                {
                    let (_, open_idx) = self.open_stack[pos];
                    self.truncate_open(pos);
                    self.pair[open_idx as usize] = idx;
                    self.pair[idx as usize] = open_idx;
                    if kind == TKind::RParen
                        && (self.toks[open_idx as usize].flags & TOK_FLAG_CTRL_PAREN) != 0
                    {
                        self.toks[idx as usize].flags |= TOK_FLAG_CTRL_PAREN;
                    }
                }
            }
            _ => {}
        }
        idx
    }

    #[inline(always)]
    pub fn close_of(&self, open_idx: usize) -> Option<usize> {
        let p = *self.pair.get(open_idx)?;
        (p != u32::MAX && (p as usize) > open_idx).then_some(p as usize)
    }
}

#[inline]
fn backslash_nl_len(src: &[u8], i: usize) -> usize {
    if src.get(i) != Some(&b'\\') {
        return 0;
    }
    match (src.get(i + 1), src.get(i + 2)) {
        (Some(&b'\n'), _) => 2,
        (Some(&b'\r'), Some(&b'\n')) => 3,
        _ => 0,
    }
}

fn skip_quoted_escaped_line(
    src: &[u8],
    mut i: usize,
    quote: u8,
    stop_nl: bool,
    tier: SimdTier,
) -> usize {
    let len = src.len();
    while i < len {
        i += if stop_nl {
            find_byte3(&src[i..], quote, b'\\', b'\n', tier)
        } else {
            find_byte2(&src[i..], quote, b'\\', tier)
        };
        if i >= len {
            return len;
        }
        if src[i] == b'\\' {
            let bnl = backslash_nl_len(src, i);
            i = if bnl > 0 { (i + bnl).min(len) } else { (i + 2).min(len) };
        } else if stop_nl && src[i] == b'\n' {
            return i;
        } else {
            return i + 1;
        }
    }
    len
}

fn skip_rust_raw_str(src: &[u8], after_r: usize, tier: SimdTier) -> Option<usize> {
    let mut p = after_r;
    let mut hashes = 0usize;
    while p < src.len() && src[p] == b'#' {
        hashes += 1;
        p += 1;
    }
    if hashes > 255 || p >= src.len() || src[p] != b'"' {
        return None;
    }
    p += 1;
    while p < src.len() {
        p += find_byte1(&src[p..], b'"', tier);
        if p >= src.len() {
            return Some(src.len());
        }
        p += 1;
        if p + hashes <= src.len() && src[p..p + hashes].iter().all(|&b| b == b'#') {
            return Some(p + hashes);
        }
    }
    Some(src.len())
}

fn skip_cpp_raw_str(src: &[u8], after_r_quote: usize, tier: SimdTier) -> Option<usize> {
    let window = &src[after_r_quote..src.len().min(after_r_quote + 17)];
    let open_paren = window.iter().position(|&b| b == b'(')?;
    let delim = &window[..open_paren];
    if !delim.iter().all(|&b| b.is_ascii_graphic() && !matches!(b, b'(' | b')' | b'\\' | b'"')) {
        return None;
    }
    let mut p = after_r_quote + open_paren + 1;
    while p < src.len() {
        p += find_byte1(&src[p..], b')', tier);
        if p >= src.len() {
            return None;
        }
        if p + 1 + delim.len() < src.len()
            && &src[p + 1..p + 1 + delim.len()] == delim
            && src[p + 1 + delim.len()] == b'"'
        {
            return Some(p + 2 + delim.len());
        }
        p += 1;
    }
    None
}

fn can_precede_js_regex(prev: Option<Tok>, src: &[u8]) -> bool {
    let Some(t) = prev else { return true };
    if (t.flags & TOK_FLAG_EXPR_END) != 0 {
        return false;
    }
    match t.kind {
        // `LAngle` excluded so JSX closing tags `</Foo>` are never misread as regex!
        TKind::LParen
        | TKind::LBrace
        | TKind::LBrack
        | TKind::Comma
        | TKind::Semi
        | TKind::Colon
        | TKind::Eq
        | TKind::Bang
        | TKind::Arrow
        | TKind::Other
        | TKind::Star => true,
        TKind::RParen => (t.flags & TOK_FLAG_CTRL_PAREN) != 0,
        TKind::Ident => matches!(
            t.slice(src),
            b"return"
                | b"throw"
                | b"case"
                | b"typeof"
                | b"void"
                | b"delete"
                | b"in"
                | b"of"
                | b"instanceof"
                | b"new"
                | b"yield"
                | b"await"
                | b"else"
                | b"do"
                | b"default"
        ),
        _ => false,
    }
}

#[inline]
fn same_line_expr_prev(cond: bool, prev: Option<Tok>, src: &[u8], pos: usize) -> u8 {
    if cond
        && prev.is_some_and(|pt| {
            pt.kind != TKind::RBrace
                && !can_precede_js_regex(Some(pt), src)
                && !src[(pt.off as usize + pt.len as usize).min(pos)..pos].contains(&b'\n')
        })
    {
        TOK_FLAG_EXPR_END
    } else {
        0
    }
}

/// Scans a JS/TS regex literal `/.../flags` with `O(N)` line-failure memoization.
fn try_skip_js_regex(
    src: &[u8],
    slash_pos: usize,
    no_rbrack_until: &mut usize,
    no_slash_until: &mut usize,
) -> Option<usize> {
    let len = src.len();
    let mut i = slash_pos + 1;
    if i >= len || matches!(src[i], b'/' | b'*' | b'\n' | b'\r') || slash_pos < *no_slash_until {
        return None;
    }
    let mut in_class = false;
    let mut saw_slash_in_class = false;
    let mut first_rbrack = false;
    while i < len {
        match src[i] {
            b'\n' | b'\r' => {
                if in_class && !first_rbrack {
                    *no_rbrack_until = i;
                } else if !in_class && !saw_slash_in_class {
                    *no_slash_until = i;
                }
                return None;
            }
            b'\\' => {
                i += 2;
                if i > len || matches!(src.get(i - 1), Some(b'\n' | b'\r')) {
                    return None;
                }
            }
            b'[' => {
                if i < *no_rbrack_until {
                    return None;
                }
                in_class = true;
                i += 1;
            }
            b']' if in_class => {
                first_rbrack = true;
                in_class = false;
                i += 1;
            }
            b'/' if in_class => {
                saw_slash_in_class = true;
                i += 1;
            }
            b'/' => {
                i += 1;
                while i < len && src[i].is_ascii_alphabetic() {
                    i += 1;
                }
                return Some(i);
            }
            _ => i += 1,
        }
    }
    if in_class && !first_rbrack {
        *no_rbrack_until = len;
    } else if !in_class && !saw_slash_in_class {
        *no_slash_until = len;
    }
    None
}

/// Returns `true` if `'` at `pos` in TSX/JSX is likely an English apostrophe (`<p>Don't</p>`).
fn is_tsx_jsx_apostrophe(lang: Lang, src: &[u8], pos: usize, prev: Option<Tok>) -> bool {
    if can_precede_js_regex(prev, src) {
        return false;
    }
    if prev.is_some_and(|t| {
        t.kind == TKind::Ident
            && matches!(
                t.slice(src),
                b"from"
                    | b"import"
                    | b"as"
                    | b"satisfies"
                    | b"extends"
                    | b"keyof"
                    | b"infer"
                    | b"is"
                    | b"asserts"
            )
    }) {
        let mut p = pos + 1;
        while p < src.len() && src[p] != b'\n' && src[p] != b'\r' {
            if src[p] == b'\\' {
                let bnl = backslash_nl_len(src, p);
                p = (p + if bnl > 0 { bnl } else { 2 }).min(src.len());
                continue;
            }
            if src[p] == b'\'' {
                return false;
            }
            p += 1;
        }
        return true;
    }
    if lang == Lang::Tsx && pos > 0 && src[pos - 1].is_ascii_alphabetic() {
        return true;
    }
    let after_jsx_open = prev.is_some_and(|t| t.kind == TKind::RAngle);
    let after_tsx_interp_or_num =
        lang == Lang::Tsx && pos > 0 && (src[pos - 1] == b'}' || src[pos - 1].is_ascii_digit());
    let mut p = pos + 1;
    while p < src.len() {
        if src[p] == b'\\' {
            let bnl = backslash_nl_len(src, p);
            p = (p + if bnl > 0 { bnl } else { 2 }).min(src.len());
            continue;
        }
        if src[p] == b'\n' {
            return true;
        }
        if src[p] == b'\'' {
            return false;
        }
        if (after_jsx_open || after_tsx_interp_or_num)
            && src[p] == b'<'
            && src.get(p + 1) == Some(&b'/')
        {
            return true;
        }
        p += 1;
    }
    true
}

fn emit_js_template_tail(
    src: &[u8],
    tok_start: usize,
    mut i: usize,
    tier: SimdTier,
    out: &mut LexScratch,
) -> usize {
    let len = src.len();
    let mut has_interp = false;
    while i < len {
        i += find_byte3(&src[i..], b'`', b'\\', b'$', tier);
        if i >= len {
            i = len;
            break;
        }
        match src[i] {
            b'\\' => i = (i + 2).min(len),
            b'`' => {
                i += 1;
                break;
            }
            b'$' if i + 1 < len && src[i + 1] == b'{' => {
                i += 2;
                has_interp = true;
                break;
            }
            _ => i += 1,
        }
    }
    out.push(tok_start, i - tok_start, TKind::Str, TOK_FLAG_EXPR_END);
    if has_interp {
        out.tpl_stack.push(out.open_stack.len());
    }
    i
}

fn skip_block_comment(src: &[u8], mut i: usize, nested: bool, tier: SimdTier) -> usize {
    let len = src.len();
    let mut depth = 1u32;
    while i < len && depth > 0 {
        i += if nested {
            find_byte2(&src[i..], b'*', b'/', tier)
        } else {
            find_byte1(&src[i..], b'*', tier)
        };
        if i >= len {
            return len;
        }
        if nested && i + 1 < len && src[i] == b'/' && src[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if i + 1 < len && src[i] == b'*' && src[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

#[inline]
fn is_c_char_lit_open(src: &[u8], pos: usize) -> bool {
    if pos > 0 && is_ident_cont(src[pos - 1]) {
        let p = src[pos - 1];
        let valid_pfx = matches!(p, b'L' | b'u' | b'U')
            || (p == b'8'
                && pos >= 2
                && src[pos - 2] == b'u'
                && (pos < 3 || !is_ident_cont(src[pos - 3])));
        if !valid_pfx {
            return false;
        }
    }
    let mut k = pos + 1;
    while k < src.len() && src[k] != b'\n' {
        if src[k] == b'\\' {
            let bnl = backslash_nl_len(src, k);
            k = (k + if bnl > 0 { bnl } else { 2 }).min(src.len());
            continue;
        }
        if src[k] == b'\'' {
            return k > pos + 1;
        }
        k += 1;
    }
    false
}

fn skip_c_directive_line_end(src: &[u8], mut line_end: usize, tier: SimdTier) -> usize {
    let len = src.len();
    while line_end < len {
        let bnl = backslash_nl_len(src, line_end);
        if bnl > 0 {
            line_end += bnl;
        } else if src[line_end] == b'"'
            || (src[line_end] == b'\'' && is_c_char_lit_open(src, line_end))
        {
            line_end = skip_quoted_escaped_line(src, line_end + 1, src[line_end], true, tier);
        } else if line_end + 1 < len && src[line_end] == b'/' && src[line_end + 1] == b'*' {
            line_end = skip_block_comment(src, line_end + 2, false, tier);
        } else if line_end + 1 < len && src[line_end] == b'/' && src[line_end + 1] == b'/' {
            line_end += 2;
            while line_end < len {
                line_end += find_byte2(&src[line_end..], b'\n', b'\\', tier);
                if line_end >= len || src[line_end] == b'\n' {
                    break;
                }
                let c_bnl = backslash_nl_len(src, line_end);
                if c_bnl > 0 {
                    line_end += c_bnl;
                } else {
                    line_end += 1;
                }
            }
            break;
        } else if src[line_end] == b'\n' {
            break;
        } else {
            line_end += 1;
        }
    }
    line_end
}

fn is_c_if_zero(cond: &[u8]) -> bool {
    let s = cond.trim_ascii_start();
    if !s.starts_with(b"0") {
        return false;
    }
    let rest = s[1..].trim_ascii_start();
    rest.is_empty()
        || rest.starts_with(b"//")
        || (rest.len() >= 4
            && rest.starts_with(b"/*")
            && rest.ends_with(b"*/")
            && !rest[2..rest.len() - 2].windows(2).any(|w| w == b"*/"))
}

/// Skips `#if 0 ... #else/#elif/#endif` dead branch in C/C++, returning `(resume_pos, consumed_endif)`.
fn skip_c_if0_dead_branch(src: &[u8], mut i: usize, tier: SimdTier) -> (usize, bool) {
    let len = src.len();
    let mut depth = 1u32;
    let mut bol = false;
    while i < len {
        match src[i] {
            b'\n' => {
                bol = true;
                i += 1;
            }
            b' ' | b'\t' | b'\r' | b'\x0c' | b'\x0b' => {
                i += 1;
            }
            b'\\' if backslash_nl_len(src, i) > 0 => {
                i += backslash_nl_len(src, i);
            }
            b'/' if i + 1 < len && src[i + 1] == b'*' => {
                i = skip_block_comment(src, i + 2, false, tier);
            }
            b'/' if i + 1 < len && src[i + 1] == b'/' => {
                i += 2;
                while i < len {
                    i += find_byte2(&src[i..], b'\n', b'\\', tier);
                    if i >= len || src[i] == b'\n' {
                        break;
                    }
                    let bnl = backslash_nl_len(src, i);
                    if bnl > 0 {
                        i += bnl;
                    } else {
                        i += 1;
                    }
                }
            }
            b'"' => {
                bol = false;
                i = skip_quoted_escaped_line(src, i + 1, b'"', true, tier);
            }
            b'\'' if is_c_char_lit_open(src, i) => {
                bol = false;
                i = skip_quoted_escaped_line(src, i + 1, b'\'', true, tier);
            }
            b'#' if bol => {
                bol = false;
                let hash_pos = i;
                i += 1;
                while i < len && matches!(src[i], b' ' | b'\t') {
                    i += 1;
                }
                let kw_start = i;
                while i < len && is_ident_cont(src[i]) {
                    i += 1;
                }
                let kw = &src[kw_start..i];
                let end_line = skip_c_directive_line_end(src, i, tier);
                match kw {
                    b"if" | b"ifdef" | b"ifndef" => {
                        depth += 1;
                        i = end_line;
                    }
                    b"endif" => {
                        depth -= 1;
                        if depth == 0 {
                            return (end_line, true);
                        }
                        i = end_line;
                    }
                    b"else" | b"elif" | b"elifdef" | b"elifndef" if depth == 1 => {
                        return (hash_pos, false);
                    }
                    _ => i = end_line,
                }
            }
            _ => {
                bol = false;
                i += 1;
                while i < len && !matches!(src[i], b'\n' | b'/' | b'"' | b'\'' | b'\\') {
                    i += 1;
                }
            }
        }
    }
    (len, true)
}

pub(crate) fn tokenize(src: &[u8], lang: Lang, tier: SimdTier, out: &mut LexScratch) {
    out.toks.clear();
    out.pair.clear();
    out.dollar_spans.clear();
    out.open_stack.clear();
    out.open_counts = [0; 3];
    out.pp_stack.clear();
    out.pp_undo.clear();
    out.tpl_stack.clear();
    out.indent_stack.clear();
    out.toks.reserve(src.len() / 6 + 16);
    out.pair.reserve(src.len() / 6 + 16);

    match lang {
        Lang::Python => tokenize_python(src, tier, out),
        Lang::Sql => tokenize_sql(src, tier, out),
        _ => tokenize_brace(src, lang, tier, out),
    }
}

fn tokenize_brace(src: &[u8], lang: Lang, tier: SimdTier, out: &mut LexScratch) {
    let mut i = if src.starts_with(b"\xEF\xBB\xBF") { 3usize } else { 0usize };
    let len = src.len();
    let is_rust = lang == Lang::Rust;
    let is_c_like = matches!(lang, Lang::C | Lang::Cpp);
    let is_js_like = matches!(lang, Lang::TypeScript | Lang::Tsx | Lang::JavaScript);
    let allow_dollar_ident = matches!(
        lang,
        Lang::TypeScript
            | Lang::Tsx
            | Lang::JavaScript
            | Lang::Java
            | Lang::Solidity
            | Lang::C
            | Lang::Cpp
    );
    let mut at_line_start = true;
    let mut no_rbrack_until = 0usize;
    let mut no_slash_until = 0usize;
    let mut regex_fails_on_line = 0u32;
    let mut raw_str_fails = 0u8;

    while i < len {
        let b = src[i];
        match b {
            b' ' | b'\t' | b'\r' => {
                if !is_c_like {
                    let adv = skip_all_ws(&src[i..], tier);
                    if is_js_like && regex_fails_on_line > 0 && src[i..i + adv].contains(&b'\n') {
                        regex_fails_on_line = 0;
                    }
                    i += adv;
                } else {
                    i += 1;
                    while i < len && matches!(src[i], b' ' | b'\t' | b'\r') {
                        i += 1;
                    }
                }
            }
            b'\n' => {
                at_line_start = true;
                regex_fails_on_line = 0;
                i += 1;
            }
            b'\\' if is_c_like && backslash_nl_len(src, i) > 0 => {
                i += backslash_nl_len(src, i);
            }
            b'#' if is_c_like && at_line_start => {
                at_line_start = false;
                let dir_start = i;
                i += 1;
                while i < len && matches!(src[i], b' ' | b'\t') {
                    i += 1;
                }
                let kw_s = i;
                while i < len && is_ident_cont(src[i]) {
                    i += 1;
                }
                let kw = &src[kw_s..i];
                let line_end = skip_c_directive_line_end(src, i, tier);
                match kw {
                    b"include" | b"define" => {
                        out.push(dir_start, line_end - dir_start, TKind::Preproc, 0);
                        i = line_end;
                    }
                    b"if" => {
                        if is_c_if_zero(&src[i..line_end]) {
                            let (resume, hit_endif) = skip_c_if0_dead_branch(src, line_end, tier);
                            if !hit_endif {
                                out.pp_push();
                            }
                            i = resume;
                            at_line_start = !hit_endif;
                        } else {
                            out.pp_push();
                            i = line_end;
                        }
                    }
                    b"ifdef" | b"ifndef" => {
                        out.pp_push();
                        i = line_end;
                    }
                    b"else" | b"elif" | b"elifdef" | b"elifndef" => {
                        out.pp_else_or_elif();
                        if kw == b"elif" && is_c_if_zero(&src[i..line_end]) {
                            let (resume, hit_endif) = skip_c_if0_dead_branch(src, line_end, tier);
                            if hit_endif {
                                out.pp_endif();
                            }
                            i = resume;
                            at_line_start = !hit_endif;
                        } else {
                            i = line_end;
                        }
                    }
                    b"endif" => {
                        out.pp_endif();
                        i = line_end;
                    }
                    _ => i = line_end,
                }
            }
            b'#' if i == 0 && src.starts_with(b"#!") && !is_rust => {
                i += find_byte1(src, b'\n', tier);
            }
            b'/' if i + 1 < len && src[i + 1] == b'/' => {
                at_line_start = false;
                let end = i + 2 + find_byte1(&src[i + 2..], b'\n', tier);
                let is_doc = if is_rust || lang == Lang::Solidity {
                    i + 2 < len && (src[i + 2] == b'/' || src[i + 2] == b'!')
                } else {
                    matches!(lang, Lang::Go | Lang::C | Lang::Cpp)
                };
                if is_doc {
                    out.push(i, end - i, TKind::Doc, 0);
                }
                i = end;
            }
            b'/' if i + 1 < len && src[i + 1] == b'*' => {
                at_line_start = false;
                let is_doc = i + 2 < len
                    && (src[i + 2] == b'*' || (is_rust && src[i + 2] == b'!'))
                    && src.get(i + 3) != Some(&b'/');
                let end = skip_block_comment(src, i + 2, is_rust, tier);
                if is_doc {
                    out.push(i, end - i, TKind::Doc, 0);
                }
                i = end;
            }
            b'/' if is_js_like
                && (can_precede_js_regex(out.last_code_tok(), src)
                    || out.last_code_tok().is_some_and(|pt| {
                        pt.kind == TKind::RBrace
                            && (pt.flags & TOK_FLAG_EXPR_END) == 0
                            && src[(pt.off as usize + pt.len as usize).min(i)..i].contains(&b'\n')
                    })) =>
            {
                at_line_start = false;
                if let Some(end) =
                    try_skip_js_regex(src, i, &mut no_rbrack_until, &mut no_slash_until)
                {
                    out.push(i, end - i, TKind::Str, 0);
                    i = end;
                } else {
                    regex_fails_on_line += 1;
                    if regex_fails_on_line >= 16 {
                        no_slash_until = i + 1 + find_byte1(&src[i + 1..], b'\n', tier);
                    }
                    out.push(i, 1, TKind::Other, 0);
                    i += 1;
                }
            }
            b'"' => {
                at_line_start = false;
                let start = i;
                if lang == Lang::Java && src[i..].starts_with(b"\"\"\"") {
                    i += 3;
                    while i < len {
                        i += find_byte2(&src[i..], b'"', b'\\', tier);
                        if i >= len {
                            break;
                        }
                        if src[i] == b'\\' {
                            i = (i + 2).min(len);
                        } else if src[i..].starts_with(b"\"\"\"") {
                            i += 3;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                } else {
                    i = skip_quoted_escaped_line(src, i + 1, b'"', !is_rust, tier);
                }
                out.push(start, i - start, TKind::Str, 0);
            }
            b'\'' => {
                at_line_start = false;
                if is_rust {
                    if i + 2 < len
                        && src[i + 1] != b'\\'
                        && src[i + 1] < 0x80
                        && src[i + 2] == b'\''
                    {
                        i += 3;
                    } else if i + 1 < len && src[i + 1] == b'\\' {
                        i = skip_quoted_escaped_line(src, i + 1, b'\'', true, tier);
                    } else if i + 1 < len && src[i + 1] >= 0x80 {
                        let rest = &src[i + 1..];
                        let head = &rest[..rest.len().min(4)];
                        let ch_opt = match std::str::from_utf8(head) {
                            Ok(s) => s.chars().next(),
                            Err(e) if e.valid_up_to() > 0 => {
                                std::str::from_utf8(&head[..e.valid_up_to()])
                                    .ok()
                                    .and_then(|s| s.chars().next())
                            }
                            Err(_) => None,
                        };
                        if let Some(ch) = ch_opt {
                            i += if rest.get(ch.len_utf8()) == Some(&b'\'') {
                                1 + ch.len_utf8() + 1
                            } else {
                                1 + skip_ident_cont_no_dollar(rest, tier)
                            };
                        } else {
                            i += 2;
                        }
                    } else {
                        i += 1;
                        if i < len && is_ident_start_no_dollar(src[i]) {
                            i += 1 + skip_ident_cont_no_dollar(&src[i + 1..], tier);
                        }
                    }
                } else if matches!(lang, Lang::Tsx | Lang::JavaScript)
                    && is_tsx_jsx_apostrophe(lang, src, i, out.toks.last().copied())
                {
                    out.push(i, 1, TKind::Other, 0);
                    i += 1;
                } else {
                    let start = i;
                    i = skip_quoted_escaped_line(src, i + 1, b'\'', true, tier);
                    out.push(start, i - start, TKind::Str, 0);
                }
            }
            b'`' if matches!(lang, Lang::Go | Lang::TypeScript | Lang::Tsx | Lang::JavaScript) => {
                at_line_start = false;
                let start = i;
                if lang == Lang::Go {
                    i += 1;
                    i += find_byte1(&src[i..], b'`', tier);
                    if i < len {
                        i += 1;
                    }
                    out.push(start, i - start, TKind::Str, 0);
                } else {
                    i = emit_js_template_tail(src, start, i + 1, tier, out);
                }
            }
            b'}' => {
                at_line_start = false;
                if is_js_like
                    && let Some(&tpl_depth) = out.tpl_stack.last()
                    && out.open_stack.len() == tpl_depth
                {
                    out.tpl_stack.pop();
                    i = emit_js_template_tail(src, i, i + 1, tier, out);
                    continue;
                }
                out.push(i, 1, TKind::RBrace, 0);
                i += 1;
            }
            c if (allow_dollar_ident && is_ident_start(c))
                || (!allow_dollar_ident && is_ident_start_no_dollar(c)) =>
            {
                at_line_start = false;
                if is_rust
                    && c == b'r'
                    && src.get(i + 1) == Some(&b'#')
                    && src.get(i + 2).is_some_and(|&x| is_ident_start_no_dollar(x))
                {
                    let id_s = i + 2;
                    let n = 1 + skip_ident_cont_no_dollar(&src[id_s + 1..], tier);
                    out.push(id_s, n, TKind::Ident, TOK_FLAG_RAW_IDENT);
                    i = id_s + n;
                    continue;
                }
                if is_rust && matches!(c, b'r' | b'b' | b'c') && i + 1 < len {
                    if matches!(c, b'b' | b'c') && src[i + 1] == b'"' {
                        let start = i;
                        i = skip_quoted_escaped_line(src, i + 2, b'"', false, tier);
                        out.push(start, i - start, TKind::Str, 0);
                        continue;
                    }
                    if c == b'b' && src[i + 1] == b'\'' {
                        i = skip_quoted_escaped_line(src, i + 2, b'\'', true, tier);
                        continue;
                    }
                    let r_after = if c == b'r' && (src[i + 1] == b'"' || src[i + 1] == b'#') {
                        Some(i + 1)
                    } else if matches!(c, b'b' | b'c')
                        && src[i + 1] == b'r'
                        && i + 2 < len
                        && (src[i + 2] == b'"' || src[i + 2] == b'#')
                    {
                        Some(i + 2)
                    } else {
                        None
                    };
                    if let Some(ra) = r_after
                        && let Some(end) = skip_rust_raw_str(src, ra, tier)
                    {
                        out.push(i, end - i, TKind::Str, 0);
                        i = end;
                        continue;
                    }
                }
                if is_c_like && raw_str_fails < 32 {
                    let r_quote = if c == b'R' && src.get(i + 1) == Some(&b'"') {
                        Some(i + 2)
                    } else if matches!(c, b'L' | b'u' | b'U')
                        && src.get(i + 1) == Some(&b'R')
                        && src.get(i + 2) == Some(&b'"')
                    {
                        Some(i + 3)
                    } else if src[i..].starts_with(b"u8R\"") {
                        Some(i + 4)
                    } else {
                        None
                    };
                    if let Some(rq) = r_quote {
                        if let Some(end) = skip_cpp_raw_str(src, rq, tier) {
                            out.push(i, end - i, TKind::Str, 0);
                            i = end;
                            continue;
                        }
                        raw_str_fails = raw_str_fails.saturating_add(1);
                    }
                }
                let n = 1 + if allow_dollar_ident {
                    skip_ident_cont(&src[i + 1..], tier)
                } else {
                    skip_ident_cont_no_dollar(&src[i + 1..], tier)
                };
                out.push(i, n, TKind::Ident, 0);
                i += n;
            }
            c if c.is_ascii_digit() => {
                at_line_start = false;
                i += 1;
                while i < len {
                    let d = src[i];
                    if d.is_ascii_alphanumeric() || d == b'_' || d == b'.' {
                        i += 1;
                    } else if is_c_like
                        && d == b'\''
                        && i + 1 < len
                        && src[i + 1].is_ascii_alphanumeric()
                    {
                        i += 2;
                    } else {
                        break;
                    }
                }
                out.push(i - 1, 1, TKind::Other, TOK_FLAG_EXPR_END);
            }
            _ => {
                at_line_start = false;
                let (kind, adv, flags) = match b {
                    b'{' => (TKind::LBrace, 1, 0),
                    b'(' => {
                        let ctrl = is_js_like
                            && out.last_code_tok().is_some_and(|pt| {
                                pt.kind == TKind::Ident
                                    && matches!(
                                        pt.slice(src),
                                        b"if" | b"while" | b"for" | b"with" | b"catch"
                                    )
                            });
                        (TKind::LParen, 1, if ctrl { TOK_FLAG_CTRL_PAREN } else { 0 })
                    }
                    b')' => (TKind::RParen, 1, 0),
                    b'[' => (TKind::LBrack, 1, 0),
                    b']' => (TKind::RBrack, 1, 0),
                    b'<' => (TKind::LAngle, 1, 0),
                    b'>' => (TKind::RAngle, 1, 0),
                    b';' => (TKind::Semi, 1, 0),
                    b':' if src.get(i + 1) == Some(&b':') => (TKind::Colon2, 2, 0),
                    b':' => (TKind::Colon, 1, 0),
                    b'.' => (TKind::Dot, 1, 0),
                    b',' => (TKind::Comma, 1, 0),
                    b'-' if src.get(i + 1) == Some(&b'>') => (TKind::Arrow, 2, 0),
                    b'=' if src.get(i + 1) == Some(&b'>') => (TKind::Arrow, 2, TOK_FLAG_FAT_ARROW),
                    b'=' | b'!' if src.get(i + 1) == Some(&b'=') => (TKind::Other, 2, 0),
                    b'!' => (
                        TKind::Bang,
                        1,
                        same_line_expr_prev(
                            matches!(lang, Lang::TypeScript | Lang::Tsx),
                            out.last_code_tok(),
                            src,
                            i,
                        ),
                    ),
                    b'+' | b'-' if src.get(i + 1) == Some(&b) => (
                        TKind::Other,
                        2,
                        same_line_expr_prev(is_js_like, out.last_code_tok(), src, i),
                    ),
                    b'#' => (TKind::Hash, 1, 0),
                    b'@' => (TKind::At, 1, 0),
                    b'=' => (TKind::Eq, 1, 0),
                    b'*' => (TKind::Star, 1, 0),
                    _ => (TKind::Other, 1, 0),
                };
                out.push(i, adv, kind, flags);
                i += adv;
            }
        }
    }
}

const MAX_PY_FSTR_DEPTH: u8 = 12;

#[inline]
fn py_str_prefix(pfx: &[u8], next_b: Option<&u8>) -> Option<(u8, bool, bool)> {
    if pfx.len() <= 3
        && let Some(&q @ (b'"' | b'\'')) = next_b
        && pfx.iter().all(|&ch| matches!(ch.to_ascii_lowercase(), b'r' | b'f' | b'b' | b'u' | b't'))
    {
        let is_interp = pfx.iter().any(|&ch| matches!(ch.to_ascii_lowercase(), b'f' | b't'));
        let is_raw = pfx.iter().any(|&ch| ch.eq_ignore_ascii_case(&b'r'));
        Some((q, is_interp, is_raw))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn skip_py_string(
    src: &[u8],
    start_quote: usize,
    quote: u8,
    is_fstr: bool,
    is_raw: bool,
    depth: u8,
    tier: SimdTier,
    out: &mut LexScratch,
) -> usize {
    let len = src.len();
    let triple = src[start_quote..].starts_with(&[quote, quote, quote]);
    let mut i = start_quote + if triple { 3 } else { 1 };
    while i < len {
        if is_fstr && depth < MAX_PY_FSTR_DEPTH {
            let seg_end = if triple {
                len
            } else {
                let win = (i + 256).min(len);
                i + find_byte1(&src[i..win], b'\n', tier)
            };
            i += find_byte3(&src[i..seg_end], quote, b'\\', b'{', tier);
        } else if triple {
            i += find_byte2(&src[i..], quote, b'\\', tier);
        } else {
            i += find_byte3(&src[i..], quote, b'\\', b'\n', tier);
        }
        if i >= len {
            return len;
        }
        let c = src[i];
        if !triple && c == b'\n' {
            return i;
        } else if c == b'\\' {
            let step = if src.get(i + 1) == Some(&b'\r') && src.get(i + 2) == Some(&b'\n') {
                3
            } else if src.get(i + 1) == Some(&b'\n') {
                2
            } else if is_raw && !src.get(i + 1).is_some_and(|&x| x == b'\\' || x == quote) {
                1
            } else {
                2
            };
            i = (i + step).min(len);
        } else if is_fstr && depth < MAX_PY_FSTR_DEPTH && c == b'{' {
            if src.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            i += 1;
            let saved_open = out.open_stack.len();
            let mut bd = 1u32;
            let mut sub_paren = 0u32;
            let mut in_fmt_spec = false;
            while i < len && bd > 0 {
                let b = src[i];
                let raw_fmt = in_fmt_spec && bd == 1;
                if !triple && b == b'\n' && raw_fmt {
                    break;
                }
                if b == b'{' {
                    bd += 1;
                    i += 1;
                } else if b == b'}' {
                    bd -= 1;
                    i += 1;
                } else if b == b'#' && !raw_fmt {
                    i += 1 + find_byte1(&src[i + 1..], b'\n', tier);
                } else if !raw_fmt && (b == b'"' || b == b'\'') {
                    i = skip_py_string(src, i, b, false, false, depth + 1, tier, out);
                } else if bd == 1 && sub_paren == 0 && b == b':' && src.get(i + 1) != Some(&b'=') {
                    in_fmt_spec = true;
                    i += 1;
                } else if !raw_fmt && is_ident_start_no_dollar(b) {
                    let n = 1 + skip_ident_cont_no_dollar(&src[i + 1..], tier);
                    if let Some((nq, nf, nr)) = py_str_prefix(&src[i..i + n], src.get(i + n)) {
                        i = skip_py_string(src, i + n, nq, nf, nr, depth + 1, tier, out);
                    } else {
                        out.push(i, n, TKind::Ident, 0);
                        i += n;
                    }
                } else if !raw_fmt && b == b'(' {
                    sub_paren += 1;
                    out.push(i, 1, TKind::LParen, 0);
                    i += 1;
                } else if !raw_fmt && b == b')' {
                    if sub_paren > 0 {
                        sub_paren -= 1;
                        out.push(i, 1, TKind::RParen, 0);
                    }
                    i += 1;
                } else if !raw_fmt && matches!(b, b'[' | b']') {
                    if b == b'[' {
                        sub_paren += 1;
                    } else {
                        sub_paren = sub_paren.saturating_sub(1);
                    }
                    i += 1;
                } else if !raw_fmt && b == b'.' {
                    out.push(i, 1, TKind::Dot, 0);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            out.truncate_open(saved_open);
        } else if c == quote {
            if triple {
                if src[i..].starts_with(&[quote, quote, quote]) {
                    return i + 3;
                }
                i += 1;
            } else {
                return i + 1;
            }
        }
    }
    len
}

fn tokenize_python(src: &[u8], tier: SimdTier, out: &mut LexScratch) {
    let mut i = if src.starts_with(b"\xEF\xBB\xBF") { 3usize } else { 0usize };
    let len = src.len();
    out.indent_stack.push(0);
    let mut bol = true;
    let mut bracket_depth: u32 = 0;

    while i < len {
        if bol && bracket_depth == 0 {
            let mut col = 0u32;
            while i < len {
                match src[i] {
                    b' ' => {
                        col += 1;
                        i += 1;
                    }
                    b'\t' => {
                        col = (col + 8) & !7;
                        i += 1;
                    }
                    b'\r' => i += 1,
                    _ => break,
                }
            }
            if i >= len {
                break;
            }
            if src[i] == b'\n' {
                i += 1;
                continue;
            }
            if src[i] == b'#' {
                i += 1 + find_byte1(&src[i + 1..], b'\n', tier);
                if i < len && src[i] == b'\n' {
                    i += 1;
                }
                continue;
            }
            bol = false;
            let cur_indent = *out.indent_stack.last().unwrap_or(&0);
            if col > cur_indent {
                out.indent_stack.push(col);
                out.push(i, 0, TKind::LBrace, 0);
            } else {
                while col < *out.indent_stack.last().unwrap_or(&0) && out.indent_stack.len() > 1 {
                    out.indent_stack.pop();
                    out.push(i, 0, TKind::RBrace, 0);
                }
            }
        }

        let b = src[i];
        match b {
            b' ' | b'\t' | b'\r' => {
                i += 1;
                while i < len && matches!(src[i], b' ' | b'\t' | b'\r') {
                    i += 1;
                }
            }
            b'\\' if backslash_nl_len(src, i) > 0 => {
                i += backslash_nl_len(src, i);
            }
            b'\n' => {
                if bracket_depth == 0 {
                    if out.toks.last().is_some_and(|t| t.kind != TKind::Newline) {
                        out.push(i, 1, TKind::Newline, 0);
                    }
                    bol = true;
                }
                i += 1;
            }
            b'#' => i += 1 + find_byte1(&src[i + 1..], b'\n', tier),
            b'"' | b'\'' => {
                let start = i;
                i = skip_py_string(src, i, b, false, false, 0, tier, out);
                out.push(start, i - start, TKind::Str, 0);
            }
            c if is_ident_start_no_dollar(c) => {
                let n = 1 + skip_ident_cont_no_dollar(&src[i + 1..], tier);
                if let Some((q, is_f, is_r)) = py_str_prefix(&src[i..i + n], src.get(i + n)) {
                    let start = i;
                    i = skip_py_string(src, i + n, q, is_f, is_r, 0, tier, out);
                    out.push(start, i - start, TKind::Str, 0);
                    continue;
                }
                out.push(i, n, TKind::Ident, 0);
                i += n;
            }
            c if c.is_ascii_digit() => {
                i += 1;
                while i < len
                    && (src[i].is_ascii_alphanumeric() || src[i] == b'_' || src[i] == b'.')
                {
                    i += 1;
                }
                out.push(i - 1, 1, TKind::Other, 0);
            }
            _ => {
                let (kind, adv) = match b {
                    b'(' => {
                        bracket_depth += 1;
                        (TKind::LParen, 1)
                    }
                    b')' => {
                        bracket_depth = bracket_depth.saturating_sub(1);
                        (TKind::RParen, 1)
                    }
                    b'[' | b'{' => {
                        bracket_depth += 1;
                        (TKind::LBrack, 1)
                    }
                    b']' | b'}' => {
                        bracket_depth = bracket_depth.saturating_sub(1);
                        (TKind::RBrack, 1)
                    }
                    b':' if i + 1 < len && src[i + 1] == b'=' => (TKind::Eq, 2),
                    b':' => (TKind::Colon, 1),
                    b';' => (TKind::Newline, 1),
                    b'.' => (TKind::Dot, 1),
                    b',' => (TKind::Comma, 1),
                    b'-' if i + 1 < len && src[i + 1] == b'>' => (TKind::Arrow, 2),
                    b'@' => (TKind::At, 1),
                    b'=' if i + 1 < len && src[i + 1] == b'=' => (TKind::Other, 2),
                    b'=' => (TKind::Eq, 1),
                    b'*' => (TKind::Star, 1),
                    _ => (TKind::Other, 1),
                };
                out.push(i, adv, kind, 0);
                i += adv;
            }
        }
    }
    out.open_stack.retain(|&(k, _)| k == TKind::LBrace);
    out.open_counts = [out.open_stack.len() as u32, 0, 0];
    let eof_pos = len.saturating_sub(1);
    while out.indent_stack.len() > 1 {
        out.indent_stack.pop();
        out.push(eof_pos, 0, TKind::RBrace, 0);
    }
}

fn tokenize_sql(src: &[u8], tier: SimdTier, out: &mut LexScratch) {
    let mut i = if src.starts_with(b"\xEF\xBB\xBF") { 3usize } else { 0usize };
    let len = src.len();
    while i < len {
        let b = src[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += skip_all_ws(&src[i..], tier).max(1);
            }
            b'-' if i + 1 < len && src[i + 1] == b'-' => {
                let end = i + 2 + find_byte1(&src[i + 2..], b'\n', tier);
                if src.get(i + 2) == Some(&b'-') {
                    out.push(i, end - i, TKind::Doc, 0);
                }
                i = end;
            }
            b'/' if i + 1 < len && src[i + 1] == b'*' => {
                let is_doc = src.get(i + 2) == Some(&b'*');
                let end = skip_block_comment(src, i + 2, true, tier);
                if is_doc {
                    out.push(i, end - i, TKind::Doc, 0);
                }
                i = end;
            }
            b'\'' => {
                let start = i;
                i += 1;
                while i < len {
                    i += find_byte1(&src[i..], b'\'', tier);
                    if i >= len {
                        break;
                    }
                    if src.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                }
                out.push(start, i - start, TKind::Str, 0);
            }
            b'"' | b'`' => {
                let close = b;
                let inner_s = i + 1;
                i += 1;
                while i < len && src[i] != b'\n' {
                    if src[i] == close {
                        if src.get(i + 1) == Some(&close) {
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                if i > inner_s {
                    out.push(inner_s, i - inner_s, TKind::Ident, 0);
                }
                if i < len && src[i] == close {
                    i += 1;
                }
            }
            b'[' => {
                let tight_subscript = out.toks.last().is_some_and(|pt| {
                    (pt.off as usize + pt.len as usize) == i
                        && match pt.kind {
                            TKind::RBrack | TKind::RParen => true,
                            TKind::Ident => !eq_any_icase(
                                pt.slice(src),
                                &[
                                    b"SELECT", b"FROM", b"JOIN", b"INTO", b"UPDATE", b"TABLE",
                                    b"VIEW", b"INDEX", b"ON", b"AS",
                                ],
                            ),
                            _ => false,
                        }
                });
                let starts_ident = i + 1 < len && is_ident_start_no_dollar(src[i + 1]);
                let mut close_p = i + 1;
                if !tight_subscript && starts_ident {
                    while close_p < len
                        && (is_ident_start_no_dollar(src[close_p])
                            || src[close_p].is_ascii_digit()
                            || matches!(src[close_p], b' ' | b'-' | b'$'))
                    {
                        close_p += 1;
                    }
                }
                if !tight_subscript
                    && starts_ident
                    && close_p > i + 1
                    && src.get(close_p) == Some(&b']')
                {
                    out.push(i + 1, close_p - (i + 1), TKind::Ident, 0);
                    i = close_p + 1;
                } else {
                    out.push(i, 1, TKind::LBrack, 0);
                    i += 1;
                }
            }
            b']' => {
                out.push(i, 1, TKind::RBrack, 0);
                i += 1;
            }
            b'$' => {
                let mut t_end = i + 1;
                if t_end < len && (src[t_end].is_ascii_alphabetic() || src[t_end] == b'_') {
                    t_end += 1;
                    while t_end < len && (src[t_end].is_ascii_alphanumeric() || src[t_end] == b'_')
                    {
                        t_end += 1;
                    }
                }
                if t_end < len && src[t_end] == b'$' {
                    let tag = &src[i..=t_end];
                    let body_start = t_end + 1;
                    let mut p = body_start;
                    let mut body_end = len;
                    while p < len {
                        p += find_byte1(&src[p..], b'$', tier);
                        if p >= len {
                            break;
                        }
                        if src[p..].starts_with(tag) {
                            body_end = p;
                            p += tag.len();
                            break;
                        }
                        p += 1;
                    }
                    out.dollar_spans.push((body_start as u32, body_end as u32));
                    out.push(body_start, body_end.saturating_sub(body_start), TKind::DollarBody, 0);
                    i = p;
                    continue;
                }
                out.push(i, 1, TKind::Other, 0);
                i += 1;
            }
            c if matches!(c, b'E' | b'e') && src.get(i + 1) == Some(&b'\'') => {
                let start = i;
                i += 2;
                while i < len {
                    i += find_byte2(&src[i..], b'\'', b'\\', tier);
                    if i >= len {
                        break;
                    }
                    if src[i] == b'\\' {
                        i = (i + 2).min(len);
                    } else if src.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                }
                out.push(start, i - start, TKind::Str, 0);
            }
            c if is_ident_start_no_dollar(c) => {
                let n = 1 + skip_ident_cont_no_dollar(&src[i + 1..], tier);
                out.push(i, n, TKind::Ident, 0);
                i += n;
            }
            c if c.is_ascii_digit() => {
                i += 1;
                while i < len
                    && (src[i].is_ascii_alphanumeric() || src[i] == b'.' || src[i] == b'_')
                {
                    i += 1;
                }
                out.push(i - 1, 1, TKind::Other, 0);
            }
            _ => {
                let (kind, adv) = match b {
                    b'(' => (TKind::LParen, 1),
                    b')' => (TKind::RParen, 1),
                    b';' => (TKind::Semi, 1),
                    b'.' => (TKind::Dot, 1),
                    b',' => (TKind::Comma, 1),
                    b':' if src.get(i + 1) == Some(&b':') => (TKind::Colon2, 2),
                    _ => (TKind::Other, 1),
                };
                out.push(i, adv, kind, 0);
                i += adv;
            }
        }
    }
}
