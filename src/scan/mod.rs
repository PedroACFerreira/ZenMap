//! Multi-language SIMD structural scanner entrypoint and reusable per-worker scratch state.

pub mod lang_brace;
pub mod lang_cpp;
pub mod lang_py_sql;
pub mod lang_ts_jvm;
pub mod lex;

use crate::{
    model::{Lang, ParsedUnit, is_test_path},
    simd::{SimdTier, active_tier, build_line_offsets, is_likely_binary, line_for_offset},
};
use lex::LexScratch;

pub struct ScannerScratch {
    pub tier: SimdTier,
    pub lex: LexScratch,
    pub sub_lex: LexScratch,
    pub line_offs: Vec<u32>,
    pub sig_buf: Vec<u8>,
    pub doc_buf: Vec<u8>,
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

    #[inline]
    pub fn line_of(&self, byte_off: u32, hint: &mut usize) -> u32 {
        line_for_offset(&self.line_offs, byte_off, hint)
    }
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

/// Scans `src` into `out` when the caller has already verified `!is_likely_binary(src)`
/// (eliminating duplicate 8 KiB SIMD binary scans across 60k-file builds!).
pub fn scan_source_prechecked(
    src: &[u8],
    lang: Lang,
    rel_slash: &str,
    scratch: &mut ScannerScratch,
    out: &mut ParsedUnit,
) {
    out.clear();
    build_line_offsets(src, scratch.tier, &mut scratch.line_offs);
    let total_lines = if src.is_empty() {
        0
    } else if src.ends_with(b"\n") {
        (scratch.line_offs.len() - 1) as u32
    } else {
        scratch.line_offs.len() as u32
    };
    out.total_lines = total_lines;
    out.is_test_file = is_test_path(rel_slash);

    lex::tokenize(src, lang, scratch.tier, &mut scratch.lex);

    match lang {
        Lang::Python => lang_py_sql::extract_python(src, rel_slash, scratch, out),
        Lang::Sql => lang_py_sql::extract_sql(src, rel_slash, scratch, out),
        _ => lang_brace::extract_brace_lang(src, lang, rel_slash, scratch, out),
    }
}

/// Collapses internal whitespace/newlines in `raw` into a single-line signature capped to `max_len` bytes.
pub fn normalize_sig_bytes(raw: &[u8], max_len: usize, buf: &mut Vec<u8>) {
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
                // Trim to UTF-8 char boundary
                while !buf.is_empty() && (buf[buf.len() - 1] & 0b1100_0000) == 0b1000_0000 {
                    buf.pop();
                }
                if !buf.is_empty() && buf[buf.len() - 1] >= 0x80 {
                    // Check if valid UTF-8, otherwise pop lead byte
                    if std::str::from_utf8(buf).is_err() {
                        buf.pop();
                    }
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
pub fn clean_doc_summary(raw: &[u8], out_buf: &mut Vec<u8>) {
    out_buf.clear();
    let lossy;
    let raw_s: &str = match std::str::from_utf8(raw) {
        Ok(valid) => valid,
        Err(_) => {
            lossy = String::from_utf8_lossy(raw);
            lossy.as_ref()
        }
    };
    // Strip optional Python string prefix (`r"""..."""`, `u"""..."""`, `rf"..."`) before quotes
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
    for line in s.lines() {
        let mut t = line.trim();
        let mut matched_opener = false;
        let openers: &[&str] = if is_py_docstring {
            &["\"\"\"", "'''", "\"", "'"]
        } else {
            &["/**", "/*!", "///", "//!", "//", "---", "--", "#"]
        };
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
        let closers: &[&str] =
            if is_py_docstring { &["\"\"\"", "'''", "\"", "'"] } else { &["*/"] };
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
