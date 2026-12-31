//! Multi-language SIMD structural scanner entrypoint, shared metadata/token helpers, and scratch state.

mod lang_brace;
mod lang_cpp;
mod lang_py_sql;
mod lang_ts_jvm;
mod lex;

use crate::{
    model::{Lang, ParsedUnit, Span32, is_test_path, truncate_utf8_bytes},
    simd::{SimdTier, active_tier, build_line_offsets, is_likely_binary},
};
pub(crate) use lex::{LexScratch, TKind, TOK_FLAG_FAT_ARROW, Tok, tokenize};

pub struct ScannerScratch {
    pub(crate) tier: SimdTier,
    lex: LexScratch,
    sub_lex: LexScratch,
    pub(crate) line_offs: Vec<u32>,
    sig_buf: Vec<u8>,
    doc_buf: Vec<u8>,
}

impl Default for ScannerScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl ScannerScratch {
    pub fn new() -> Self {
        Self {
            tier: active_tier(),
            lex: LexScratch::new(),
            sub_lex: LexScratch::new_empty(),
            line_offs: Vec::with_capacity(2048),
            sig_buf: Vec::with_capacity(192),
            doc_buf: Vec::with_capacity(128),
        }
    }
}

/// Shared per-declaration pending doc/decorator/attribute/test metadata across language extractors.
#[derive(Clone, Copy, Default)]
pub(in crate::scan) struct PendingMeta {
    pub doc: Span32,
    pub attr_line: u32,
    pub route: Span32,
    pub cfg_test: bool,
    pub test_fn: bool,
}

impl PendingMeta {
    #[inline]
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    #[inline]
    pub fn note_attr(&mut self, line: u32) {
        if self.attr_line == 0 {
            self.attr_line = line;
        }
    }

    #[inline]
    pub fn note_doc(&mut self, tok: Tok, line: u32) {
        self.note_attr(line);
        if self.doc.len == 0 {
            self.doc = Span32::new(tok.off, tok.len);
        }
    }

    #[inline]
    pub fn attr_or(&self, decl_line: u32) -> u32 {
        if self.attr_line != 0 { self.attr_line } else { decl_line }
    }
}

/// If `toks[i]` is `<`, advances past balanced `<...>` up to `limit` (stopping at `{`, `}`, `;`).
#[inline]
pub(in crate::scan) fn skip_angles(toks: &[Tok], i: usize, limit: usize) -> usize {
    let lim = limit.min(toks.len());
    if i >= lim || toks[i].kind != TKind::LAngle {
        return i;
    }
    let mut p = i + 1;
    let mut ad = 1u32;
    while p < lim && ad > 0 {
        match toks[p].kind {
            TKind::LAngle => ad += 1,
            TKind::RAngle => ad -= 1,
            TKind::LBrace | TKind::RBrace | TKind::Semi => break,
            _ => {}
        }
        p += 1;
    }
    p
}

/// Advances to the next top-level `;` up to `limit`, jumping over paired `{...}`, `(...)`, `[...]`.
#[inline]
pub(in crate::scan) fn skip_to_semi(lex: &LexScratch, mut i: usize, limit: usize) -> usize {
    let toks = &lex.toks;
    let lim = limit.min(toks.len());
    while i < lim && toks[i].kind != TKind::Semi {
        if matches!(toks[i].kind, TKind::LBrace | TKind::LParen | TKind::LBrack)
            && let Some(cb) = lex.close_of(i)
            && cb < lim
        {
            i = cb + 1;
            continue;
        }
        i += 1;
    }
    i
}

/// Advances to `{` or `;`, capturing the first balanced `(open, close)` parameter list along the way.
pub(in crate::scan) fn scan_params_to_body(
    lex: &LexScratch,
    mut p: usize,
) -> (usize, Option<(usize, usize)>) {
    let toks = &lex.toks;
    let n = toks.len();
    let mut params = None;
    while p < n && !matches!(toks[p].kind, TKind::LBrace | TKind::Semi) {
        if toks[p].kind == TKind::LParen
            && let Some(cp) = lex.close_of(p)
        {
            if params.is_none() {
                params = Some((p, cp));
            }
            p = cp + 1;
            continue;
        }
        p += 1;
    }
    (p, params)
}

/// Formats `<METHOD_UPPER> <path>` (stripping control bytes, UTF-8 capped) into `out` and returns its `Span32`.
pub(in crate::scan) fn push_http_route(method: &[u8], path: &[u8], out: &mut ParsedUnit) -> Span32 {
    let mut buf = [0u8; 96];
    let mut n = 0usize;
    for &c in method.iter().take(16) {
        if c >= 0x20 && c != 0x7f {
            buf[n] = c.to_ascii_uppercase();
            n += 1;
        }
    }
    buf[n] = b' ';
    n += 1;
    for &b in truncate_utf8_bytes(path, 64) {
        if b >= 0x20 && b != 0x7f && n < buf.len() {
            buf[n] = b;
            n += 1;
        }
    }
    out.push_bytes(truncate_utf8_bytes(&buf[..n], 96))
}

#[inline]
pub(in crate::scan) fn eq_any_icase(b: &[u8], kws: &[&[u8]]) -> bool {
    kws.iter().any(|k| b.eq_ignore_ascii_case(k))
}

/// Scans `src` for `lang` into `out` using zero-allocation reusable `scratch` buffers.
/// Returns `false` if `src` appears to be a binary blob.
pub fn scan_source(
    src: &[u8],
    lang: Lang,
    rel_slash: &str,
    scratch: &mut ScannerScratch,
    out: &mut ParsedUnit,
) -> bool {
    out.clear();
    if is_likely_binary(src, scratch.tier) {
        return false;
    }
    scan_source_prechecked(src, lang, rel_slash, scratch, out);
    true
}

/// Scans `src` into `out` when the caller has already verified `!is_likely_binary(src)`.
pub(crate) fn scan_source_prechecked(
    src: &[u8],
    lang: Lang,
    rel_slash: &str,
    scratch: &mut ScannerScratch,
    out: &mut ParsedUnit,
) {
    out.clear();
    build_line_offsets(src, scratch.tier, &mut scratch.line_offs);
    out.total_lines = if src.is_empty() {
        0
    } else if src.ends_with(b"\n") {
        (scratch.line_offs.len() - 1) as u32
    } else {
        scratch.line_offs.len() as u32
    };
    out.is_test_file = is_test_path(rel_slash);

    lex::tokenize(src, lang, scratch.tier, &mut scratch.lex);

    match lang {
        Lang::Python => lang_py_sql::extract_python(src, rel_slash, scratch, out),
        Lang::Sql => lang_py_sql::extract_sql(src, rel_slash, scratch, out),
        _ => lang_brace::extract_brace_lang(src, lang, rel_slash, scratch, out),
    }
}

/// Collapses internal whitespace/newlines in `raw` into a single-line signature capped to `max_len` bytes.
pub(in crate::scan) fn normalize_sig_bytes(raw: &[u8], max_len: usize, buf: &mut Vec<u8>) {
    buf.clear();
    let trimmed = raw.trim_ascii_start();
    let bounded = &trimmed[..trimmed.len().min(2048)];
    let mut prev_ws = true;
    for &b in bounded {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            if !prev_ws && buf.len() + 1 < max_len {
                buf.push(b' ');
            }
            prev_ws = true;
        } else {
            if buf.len() >= max_len {
                while !buf.is_empty() && (buf[buf.len() - 1] & 0b1100_0000) == 0b1000_0000 {
                    buf.pop();
                }
                if !buf.is_empty()
                    && buf[buf.len() - 1] >= 0x80
                    && std::str::from_utf8(buf).is_err()
                {
                    buf.pop();
                }
                buf.extend_from_slice(b"...");
                break;
            }
            buf.push(b);
            prev_ws = false;
        }
    }
    while buf.last() == Some(&b' ') {
        buf.pop();
    }
}

/// Extracts a crisp 1-line summary (`<= 120` bytes) from a raw doc comment or docstring.
pub(in crate::scan) fn clean_doc_summary(raw: &[u8], out_buf: &mut Vec<u8>) {
    out_buf.clear();
    let lossy;
    let raw_s: &str = match std::str::from_utf8(raw) {
        Ok(valid) => valid,
        Err(_) => {
            lossy = String::from_utf8_lossy(raw);
            lossy.as_ref()
        }
    };
    let mut s = raw_s.trim();
    let sb = s.as_bytes();
    let mut pfx_n = 0usize;
    while pfx_n < 2
        && pfx_n < sb.len()
        && matches!(sb[pfx_n].to_ascii_lowercase(), b'r' | b'u' | b'b' | b'f')
    {
        pfx_n += 1;
    }
    if pfx_n > 0 && matches!(sb.get(pfx_n), Some(b'"' | b'\'')) {
        s = &s[pfx_n..];
    }
    let is_block_comment = s.starts_with("/*");
    let is_py_docstring = s.starts_with('"') || s.starts_with('\'');
    let openers: &[&str] = if is_py_docstring {
        &["\"\"\"", "'''", "\"", "'"]
    } else {
        &["/**", "/*!", "///", "//!", "//", "---", "--", "#"]
    };
    let closers: &[&str] = if is_py_docstring { &["\"\"\"", "'''", "\"", "'"] } else { &["*/"] };
    for line in s.lines() {
        let mut t = line.trim();
        let mut matched_opener = false;
        for &pfx in openers {
            if let Some(rest) = t.strip_prefix(pfx) {
                t = rest.trim();
                matched_opener = true;
                break;
            }
        }
        if !matched_opener && is_block_comment {
            if let Some(rest) = t.strip_prefix("*/") {
                t = rest.trim();
            } else if let Some(rest) = t.strip_prefix('*')
                && !rest.starts_with('*')
            {
                t = rest.trim();
            }
        }
        for &sfx in closers {
            if let Some(rest) = t.strip_suffix(sfx) {
                t = rest.trim();
                break;
            }
        }
        if t.is_empty() || t.starts_with('@') || (t.starts_with('#') && t.len() == 1) {
            continue;
        }
        normalize_sig_bytes(t.as_bytes(), 116, out_buf);
        if !out_buf.is_empty() {
            return;
        }
    }
}
