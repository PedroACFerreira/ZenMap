//! Structural `ast-grep` (`0.51.4`) accelerator shim backed by `ZMAPIDX1` and `zrg`/`rg`.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

use crate::{
    index::open_or_build_index,
    model::Lang,
    stats::{TelemetryKind, maybe_record_shim_query},
    sys::{self, MAX_SOURCE_FILE_BYTES, ParentDirFdCache, RootDirHandle, read_source_bounded},
    wrapper::{ShimKind, find_in_search_paths},
};

use super::{fallback_or_err, normalize_shim_path};

const AST_KEYWORDS: &[&str] = &[
    "abstract",
    "add",
    "address",
    "all",
    "alter",
    "and",
    "anonymous",
    "any",
    "asc",
    "assembly",
    "assert",
    "async",
    "auto",
    "await",
    "begin",
    "between",
    "bigint",
    "bool",
    "boolean",
    "break",
    "byte",
    "bytes",
    "calldata",
    "cascade",
    "case",
    "catch",
    "chan",
    "char",
    "check",
    "class",
    "column",
    "commit",
    "concept",
    "const",
    "constant",
    "consteval",
    "constexpr",
    "constinit",
    "constraint",
    "constructor",
    "continue",
    "contract",
    "crate",
    "create",
    "cross",
    "database",
    "debugger",
    "declare",
    "decltype",
    "def",
    "default",
    "defer",
    "del",
    "delete",
    "desc",
    "distinct",
    "double",
    "drop",
    "dyn",
    "elif",
    "else",
    "emit",
    "end",
    "enum",
    "error",
    "event",
    "except",
    "exists",
    "explicit",
    "export",
    "extends",
    "extern",
    "external",
    "fallback",
    "fallthrough",
    "false",
    "final",
    "finally",
    "float",
    "for",
    "foreign",
    "friend",
    "from",
    "full",
    "func",
    "function",
    "get",
    "global",
    "goto",
    "grant",
    "group",
    "having",
    "immutable",
    "impl",
    "implements",
    "import",
    "index",
    "indexed",
    "infer",
    "inline",
    "inner",
    "insert",
    "instanceof",
    "int",
    "interface",
    "internal",
    "into",
    "isize",
    "join",
    "key",
    "keyof",
    "lambda",
    "left",
    "let",
    "library",
    "like",
    "limit",
    "long",
    "loop",
    "macro",
    "make",
    "map",
    "mapping",
    "match",
    "memory",
    "mod",
    "modifier",
    "module",
    "move",
    "mut",
    "mutable",
    "namespace",
    "native",
    "never",
    "new",
    "nil",
    "noexcept",
    "none",
    "nonlocal",
    "not",
    "null",
    "nullptr",
    "nulls",
    "number",
    "object",
    "offset",
    "operator",
    "order",
    "outer",
    "override",
    "package",
    "pass",
    "payable",
    "permits",
    "pragma",
    "primary",
    "private",
    "procedure",
    "protected",
    "pub",
    "public",
    "pure",
    "raise",
    "range",
    "readonly",
    "receive",
    "record",
    "ref",
    "references",
    "register",
    "replace",
    "requires",
    "restrict",
    "return",
    "returns",
    "revert",
    "revoke",
    "right",
    "rollback",
    "row",
    "rows",
    "rune",
    "satisfies",
    "schema",
    "sealed",
    "select",
    "self",
    "set",
    "short",
    "signed",
    "sizeof",
    "some",
    "static",
    "storage",
    "str",
    "strictfp",
    "string",
    "struct",
    "super",
    "switch",
    "symbol",
    "synchronized",
    "table",
    "template",
    "then",
    "this",
    "throw",
    "throws",
    "trait",
    "transient",
    "trigger",
    "true",
    "truncate",
    "try",
    "type",
    "typedef",
    "typeid",
    "typename",
    "typeof",
    "uint",
    "uintptr",
    "unchecked",
    "undefined",
    "union",
    "unique",
    "unknown",
    "unsafe",
    "unsigned",
    "update",
    "use",
    "using",
    "usize",
    "values",
    "var",
    "view",
    "virtual",
    "void",
    "volatile",
    "when",
    "where",
    "while",
    "window",
    "with",
    "yield",
];

const _: () = {
    let mut i = 0usize;
    while i < AST_KEYWORDS.len() {
        let w = AST_KEYWORDS[i].as_bytes();
        assert!(w.len() >= 3, "AST_KEYWORDS entries must be >= 3 bytes");
        let mut k = 0usize;
        while k < w.len() {
            assert!(!w[k].is_ascii_uppercase(), "AST_KEYWORDS must be lowercase ASCII");
            k += 1;
        }
        if i + 1 < AST_KEYWORDS.len() {
            let nx = AST_KEYWORDS[i + 1].as_bytes();
            let mut m = 0usize;
            let mut lt = false;
            while m < w.len() && m < nx.len() {
                if w[m] < nx[m] {
                    lt = true;
                    break;
                }
                assert!(w[m] == nx[m], "AST_KEYWORDS out of lexicographical order");
                m += 1;
            }
            if !lt {
                assert!(w.len() < nx.len(), "AST_KEYWORDS duplicate or out-of-order entry");
            }
        }
        i += 1;
    }
};

#[inline]
fn is_ast_keyword(tok: &str) -> bool {
    AST_KEYWORDS
        .binary_search_by(|kw| {
            let kb = kw.as_bytes();
            let tb = tok.as_bytes();
            for (&a, &b) in kb.iter().zip(tb.iter()) {
                let bl = b.to_ascii_lowercase();
                if a != bl {
                    return a.cmp(&bl);
                }
            }
            kb.len().cmp(&tb.len())
        })
        .is_ok()
}

fn prev_non_space_byte(b: &[u8], pos: usize) -> Option<u8> {
    let mut k = pos;
    while k > 0 {
        k -= 1;
        if !b[k].is_ascii_whitespace() {
            return Some(b[k]);
        }
    }
    None
}

fn extract_ast_anchor<'a>(pat: &'a str, lang: Option<&str>) -> Option<&'a str> {
    let b = pat.as_bytes();
    let is_rust = lang.is_some_and(|l| matches!(l.to_ascii_lowercase().as_str(), "rs" | "rust"));
    let mut best_ident: Option<&'a str> = None;
    let mut best_str: Option<&'a str> = None;
    let mut best_kw: Option<&'a str> = None;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\\' => i = (i + 2).min(b.len()),
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                // Never mistake a Rust lifetime (`&'a T`, `<'a, 'b>`, `T: 'static`) for an unclosed string quote!
                if q == b'\'' && b.get(i + 1).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
                {
                    let mut id_end = i + 2;
                    while id_end < b.len()
                        && (b[id_end].is_ascii_alphanumeric() || b[id_end] == b'_')
                    {
                        id_end += 1;
                    }
                    let closed_immediately = b.get(id_end) == Some(&b'\'');
                    let lifetime_ctx = is_rust
                        || matches!(
                            prev_non_space_byte(b, i),
                            Some(b'&' | b'<' | b'+' | b':' | b',')
                        );
                    let has_closing_on_line = {
                        let mut p = id_end;
                        let mut found = false;
                        while p < b.len() && b[p] != b'\n' {
                            if b[p] == b'\\' {
                                p = (p + 2).min(b.len());
                            } else if b[p] == b'\'' {
                                found = true;
                                break;
                            } else {
                                p += 1;
                            }
                        }
                        found
                    };
                    if !closed_immediately && (lifetime_ctx || !has_closing_on_line) {
                        i = id_end;
                        continue;
                    }
                }
                let inner_start = i + 1;
                i += 1;
                let mut has_escape_or_meta = false;
                let mut closed = false;
                while i < b.len() {
                    if b[i] == b'\\' {
                        has_escape_or_meta = true;
                        i = (i + 2).min(b.len());
                    } else if b[i] == b'$' {
                        has_escape_or_meta = true;
                        i += 1;
                    } else if b[i] == b'\n' && q != b'`' {
                        break;
                    } else if b[i] == q {
                        let inner = &pat[inner_start..i];
                        if !has_escape_or_meta {
                            let mut s = 0usize;
                            let ib = inner.as_bytes();
                            while s < ib.len() {
                                if ib[s].is_ascii_alphanumeric()
                                    || matches!(ib[s], b'_' | b'/' | b'-')
                                {
                                    let st = s;
                                    while s < ib.len()
                                        && (ib[s].is_ascii_alphanumeric()
                                            || matches!(ib[s], b'_' | b'/' | b'-'))
                                    {
                                        s += 1;
                                    }
                                    let sub = &inner[st..s];
                                    if sub.len() >= 3
                                        && best_str.is_none_or(|prev| sub.len() > prev.len())
                                    {
                                        best_str = Some(sub);
                                    }
                                } else {
                                    s += 1;
                                }
                            }
                        }
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    i = inner_start;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            }
            b'$' => {
                while i < b.len() && (b[i] == b'$' || b[i].is_ascii_alphanumeric() || b[i] == b'_')
                {
                    i += 1;
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                let tok = &pat[start..i];
                if tok.len() >= 3 {
                    if is_ast_keyword(tok) {
                        if best_kw.is_none_or(|prev| tok.len() > prev.len()) {
                            best_kw = Some(tok);
                        }
                    } else if best_ident.is_none_or(|prev| tok.len() > prev.len()) {
                        best_ident = Some(tok);
                    }
                }
            }
            _ => i += 1,
        }
    }
    best_ident.or(best_str).or(best_kw)
}

fn contains_ascii_icase(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let limit = haystack.len() - needle.len() + 1;
    for i in 0..limit {
        let b = haystack[i];
        if (b == first_lo || b == first_hi)
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return true;
        }
    }
    false
}

fn matches_standalone_ast_lang(lang_low: &str, df_lang: Lang, rel_ws: &str) -> bool {
    match lang_low {
        "rs" | "rust" => df_lang == Lang::Rust,
        "py" | "python" => df_lang == Lang::Python,
        "go" | "golang" => df_lang == Lang::Go,
        "ts" | "typescript" => df_lang == Lang::TypeScript,
        "js" | "javascript" | "mjs" | "cjs" => {
            df_lang == Lang::JavaScript
                || (df_lang == Lang::Tsx
                    && rel_ws.len() >= 4
                    && rel_ws.as_bytes()[rel_ws.len() - 4..].eq_ignore_ascii_case(b".jsx"))
        }
        "tsx" => {
            df_lang == Lang::Tsx
                && rel_ws.len() >= 4
                && rel_ws.as_bytes()[rel_ws.len() - 4..].eq_ignore_ascii_case(b".tsx")
        }
        "jsx" => {
            df_lang == Lang::Tsx
                && rel_ws.len() >= 4
                && rel_ws.as_bytes()[rel_ws.len() - 4..].eq_ignore_ascii_case(b".jsx")
        }
        "java" => df_lang == Lang::Java,
        "sol" | "solidity" => df_lang == Lang::Solidity,
        "sql" | "postgres" | "postgresql" | "sqlite" | "mysql" => df_lang == Lang::Sql,
        "c" => matches!(df_lang, Lang::C | Lang::Cpp),
        "cpp" | "c++" | "cxx" | "cc" | "hpp" => matches!(df_lang, Lang::Cpp | Lang::C),
        _ => false,
    }
}

fn strip_leading_decl_modifiers(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(after_attr) = s.strip_prefix("#[") {
            let Some(rb) = after_attr.find(']') else { break };
            s = &after_attr[rb + 1..];
            continue;
        }
        if let Some(after_at) = s.strip_prefix('@') {
            let mut idx = 0usize;
            let bytes = after_at.as_bytes();
            while idx < bytes.len()
                && (bytes[idx].is_ascii_alphanumeric() || matches!(bytes[idx], b'_' | b'.'))
            {
                idx += 1;
            }
            if idx == 0 {
                break;
            }
            let rest = after_at[idx..].trim_start();
            if let Some(in_paren) = rest.strip_prefix('(') {
                let Some(rp) = in_paren.find(')') else { break };
                s = &in_paren[rp + 1..];
            } else {
                s = rest;
            }
            continue;
        }
        if let Some(after_pub) = s.strip_prefix("pub(")
            && let Some(rp) = after_pub.find(')')
        {
            s = &after_pub[rp + 1..];
            continue;
        }
        let mut matched_mod = false;
        for m in [
            "export ",
            "default ",
            "declare ",
            "pub ",
            "public ",
            "protected ",
            "private ",
            "internal ",
            "abstract ",
            "final ",
            "static ",
            "virtual ",
            "inline ",
            "constexpr ",
            "unsafe ",
            "async ",
        ] {
            if let Some(rest) = s.strip_prefix(m) {
                s = rest;
                matched_mod = true;
                break;
            }
        }
        if !matched_mod {
            break;
        }
    }
    s
}

fn decl_ident_from_pattern<'a>(lang_raw: &str, pat: &'a str) -> Option<(&'static [Lang], &'a str)> {
    let mut p = strip_leading_decl_modifiers(pat);
    let l = lang_raw.to_ascii_lowercase();
    if matches!(l.as_str(), "rs" | "rust")
        && let Some(rest) = p.strip_prefix("const fn ")
    {
        p = &p[6..]; // leave `"fn "`
        let _ = rest;
    }
    if matches!(l.as_str(), "go" | "golang")
        && let Some(after_fn) = p.strip_prefix("func")
        && after_fn.starts_with([' ', '\t', '('])
    {
        let mut r = after_fn.trim_start();
        if let Some(in_recv) = r.strip_prefix('(') {
            let rp = in_recv.find(')')?;
            r = in_recv[rp + 1..].trim_start();
        }
        let end = r
            .as_bytes()
            .iter()
            .position(|&c| !(c.is_ascii_alphanumeric() || c == b'_'))
            .unwrap_or(r.len());
        if end > 0
            && (r.as_bytes()[0].is_ascii_alphabetic() || r.starts_with('_'))
            && !r.as_bytes().get(end).is_some_and(|&b| b >= 0x80)
        {
            return Some((&[Lang::Go], &r[..end]));
        }
        return None;
    }
    let (langs, prefixes): (&'static [Lang], &[&str]) = match l.as_str() {
        "rs" | "rust" => (
            &[Lang::Rust],
            &["fn ", "struct ", "enum ", "trait ", "type ", "const ", "static ", "mod "],
        ),
        "go" | "golang" => (&[Lang::Go], &["type "]),
        "py" | "python" => (&[Lang::Python], &["def ", "class "]),
        "ts" | "typescript" => (
            &[Lang::TypeScript, Lang::Tsx],
            &["function ", "interface ", "class ", "const enum ", "enum ", "type ", "const "],
        ),
        "tsx" => (
            &[Lang::Tsx, Lang::TypeScript],
            &["function ", "interface ", "class ", "const enum ", "enum ", "type ", "const "],
        ),
        "js" | "javascript" | "jsx" | "mjs" | "cjs" => {
            (&[Lang::JavaScript, Lang::Tsx], &["function ", "class ", "const "])
        }
        "java" => (&[Lang::Java], &["class ", "interface ", "record ", "enum "]),
        "c" | "cpp" | "c++" | "cxx" | "cc" | "hpp" => {
            (&[Lang::C, Lang::Cpp], &["class ", "struct ", "namespace ", "enum class ", "enum "])
        }
        "sol" | "solidity" => {
            (&[Lang::Solidity], &["contract ", "interface ", "library ", "function ", "event "])
        }
        _ => return None,
    };
    let is_c_family = matches!(l.as_str(), "c" | "cpp" | "c++" | "cxx" | "cc" | "hpp");
    for &kw in prefixes {
        if let Some(rest) = p.strip_prefix(kw) {
            let rest = rest.trim_start();
            let end = rest
                .as_bytes()
                .iter()
                .position(|&c| !(c.is_ascii_alphanumeric() || c == b'_'))
                .unwrap_or(rest.len());
            if end > 0
                && (rest.as_bytes()[0].is_ascii_alphabetic() || rest.starts_with('_'))
                && !rest.as_bytes().get(end).is_some_and(|&b| b >= 0x80)
            {
                let tail = rest[end..].trim_start();
                if is_c_family
                    && (tail.starts_with(';')
                        || tail.starts_with('*')
                        || tail.starts_with('&')
                        || tail.starts_with("::"))
                {
                    return None;
                }
                return Some((langs, &rest[..end]));
            }
        }
    }
    None
}

fn unquote_yaml_scalar(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || matches!(t, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
        return None;
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(inner.replace("''", "'"));
    }
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next()? {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    let clean = match t.find(" #") {
        Some(p) => t[..p].trim_end(),
        None => t,
    };
    (!clean.is_empty()).then(|| clean.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanFallbackReason {
    RewriteOrCfg,
    NoAnchor,
}

struct ParsedScanRules {
    single_lang_pat: Option<(String, String)>,
    uniform_lang: Option<String>,
    any_sql: bool,
    anchors: Vec<String>,
}

fn is_sql_ast_lang(l: &str) -> bool {
    matches!(
        l.trim().to_ascii_lowercase().as_str(),
        "sql" | "postgres" | "postgresql" | "sqlite" | "mysql"
    )
}

fn is_markdown_or_html_ast_lang(l: &str) -> bool {
    matches!(l.trim().to_ascii_lowercase().as_str(), "md" | "markdown" | "mdx" | "html")
}

fn parse_json_inline_rule(raw: &str) -> Result<ParsedScanRules, ScanFallbackReason> {
    let b = raw.as_bytes();
    let mut i = 0usize;
    let mut lang_out: Option<String> = None;
    let mut pat_out: Option<String> = None;

    let skip_ws = |mut p: usize| -> usize {
        while p < b.len() && b[p].is_ascii_whitespace() {
            p += 1;
        }
        p
    };
    let read_str = |mut p: usize| -> Option<(String, usize)> {
        let q = *b.get(p)?;
        if q != b'"' && q != b'\'' {
            return None;
        }
        p += 1;
        let mut s = String::new();
        while p < b.len() {
            let ch = b[p];
            if ch == b'\\' && q == b'"' {
                p += 1;
                let esc = *b.get(p)?;
                match esc {
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    b'\\' => s.push('\\'),
                    b'"' => s.push('"'),
                    b'/' => s.push('/'),
                    other => {
                        s.push('\\');
                        s.push(other as char);
                    }
                }
                p += 1;
            } else if ch == q {
                if q == b'\'' && b.get(p + 1) == Some(&b'\'') {
                    s.push('\'');
                    p += 2;
                } else {
                    return Some((s, p + 1));
                }
            } else {
                let c = raw[p..].chars().next()?;
                s.push(c);
                p += c.len_utf8();
            }
        }
        None
    };

    while i < b.len() {
        i = skip_ws(i);
        if i >= b.len() {
            break;
        }
        let key_opt: Option<(String, usize)> = if b[i] == b'"' || b[i] == b'\'' {
            read_str(i)
        } else if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let st = i;
            let mut e = i + 1;
            while e < b.len() && (b[e].is_ascii_alphanumeric() || matches!(b[e], b'_' | b'-')) {
                e += 1;
            }
            Some((raw[st..e].to_string(), e))
        } else {
            i += 1;
            continue;
        };
        let Some((tok, after_tok)) = key_opt else {
            return Err(ScanFallbackReason::NoAnchor);
        };
        let colon_pos = skip_ws(after_tok);
        if b.get(colon_pos) != Some(&b':') {
            i = after_tok;
            continue;
        }
        let val_pos = skip_ws(colon_pos + 1);
        match tok.as_str() {
            "fix" | "rewriters" | "files" | "ignores" | "transform" | "utils" | "matches"
            | "selector" => return Err(ScanFallbackReason::RewriteOrCfg),
            "any" | "not" => return Err(ScanFallbackReason::NoAnchor),
            "language" => {
                if lang_out.is_some() {
                    return Err(ScanFallbackReason::RewriteOrCfg);
                }
                let (val, next_i) = if matches!(b.get(val_pos), Some(b'"' | b'\'')) {
                    read_str(val_pos).ok_or(ScanFallbackReason::NoAnchor)?
                } else {
                    let mut e = val_pos;
                    while e < b.len()
                        && !b[e].is_ascii_whitespace()
                        && !matches!(b[e], b',' | b'}' | b']')
                    {
                        e += 1;
                    }
                    if e == val_pos {
                        return Err(ScanFallbackReason::NoAnchor);
                    }
                    (raw[val_pos..e].to_string(), e)
                };
                lang_out = Some(val);
                i = next_i;
                continue;
            }
            "pattern" | "context" => {
                if b.get(val_pos) == Some(&b'{') {
                    i = val_pos + 1;
                    continue;
                }
                if pat_out.is_some() {
                    return Err(ScanFallbackReason::NoAnchor);
                }
                let (val, next_i) = if matches!(b.get(val_pos), Some(b'"' | b'\'')) {
                    read_str(val_pos).ok_or(ScanFallbackReason::NoAnchor)?
                } else {
                    return Err(ScanFallbackReason::NoAnchor);
                };
                pat_out = Some(val);
                i = next_i;
                continue;
            }
            _ => {
                i = val_pos;
            }
        }
    }
    let l = lang_out.ok_or(ScanFallbackReason::NoAnchor)?;
    if is_markdown_or_html_ast_lang(&l) {
        return Err(ScanFallbackReason::RewriteOrCfg);
    }
    let p = pat_out.ok_or(ScanFallbackReason::NoAnchor)?;
    let anc = extract_ast_anchor(&p, Some(&l)).ok_or(ScanFallbackReason::NoAnchor)?.to_string();
    Ok(ParsedScanRules {
        single_lang_pat: Some((l.clone(), p)),
        uniform_lang: Some(l.clone()),
        any_sql: is_sql_ast_lang(&l),
        anchors: vec![anc],
    })
}

fn extract_yaml_doc_anchors(
    lines: &[&str],
) -> Result<(String, Option<String>, Vec<String>), ScanFallbackReason> {
    let mut lang_out: Option<String> = None;
    let mut conj_pats: Vec<String> = Vec::new();
    let mut in_pattern_obj: Option<usize> = None;
    let mut not_key_col: Option<usize> = None;
    let mut any_key_col: Option<usize> = None;
    let mut any_item_dash_col: Option<usize> = None;
    let mut any_branch_count = 0usize;
    let mut any_branch_pats: Vec<(usize, String)> = Vec::new();
    let mut saw_any = false;
    let mut any_unusable = false;

    let read_block_scalar = |parent_col: usize, start_li: usize, folded: bool| -> (String, usize) {
        let mut j = start_li;
        let mut block_indent: Option<usize> = None;
        let mut buf = String::new();
        while j < lines.len() {
            let bl = lines[j];
            if bl.trim().is_empty() {
                buf.push('\n');
                j += 1;
                continue;
            }
            let bi = bl.len() - bl.trim_start().len();
            if bi <= parent_col {
                break;
            }
            let base_i = *block_indent.get_or_insert(bi);
            let content = if bi >= base_i { &bl[base_i..] } else { bl.trim_start() };
            if !buf.is_empty() {
                buf.push(if folded { ' ' } else { '\n' });
            }
            buf.push_str(content);
            j += 1;
        }
        (buf.trim_end().to_string(), j)
    };

    let mut idx = 0usize;
    while idx < lines.len() {
        let ln = lines[idx];
        let trimmed = ln.trim();
        if trimmed == "..." {
            if lines[idx + 1..].iter().any(|r| !r.trim().is_empty() && !r.trim().starts_with('#')) {
                return Err(ScanFallbackReason::RewriteOrCfg);
            }
            break;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        let indent = ln.len() - ln.trim_start().len();
        let has_dash = trimmed == "-" || trimmed.starts_with("- ");
        let after_dash = if trimmed == "-" {
            ""
        } else if let Some(r) = trimmed.strip_prefix("- ") {
            r
        } else {
            trimmed
        };
        let key_col = if trimmed.starts_with("- ") {
            indent + 2 + (after_dash.len() - after_dash.trim_start().len())
        } else {
            indent
        };

        if let Some(pcol) = in_pattern_obj
            && (has_dash || indent <= pcol)
        {
            in_pattern_obj = None;
        }
        if let Some(ncol) = not_key_col {
            if indent == ncol && has_dash {
                return Err(ScanFallbackReason::NoAnchor);
            }
            if indent <= ncol {
                not_key_col = None;
            }
        }
        if not_key_col.is_none()
            && let Some(acol) = any_key_col
        {
            if has_dash {
                match any_item_dash_col {
                    None if indent >= acol => {
                        any_item_dash_col = Some(indent);
                        any_branch_count = 1;
                    }
                    Some(dcol) if indent == dcol => {
                        any_branch_count += 1;
                    }
                    Some(dcol) if indent < dcol => {
                        any_key_col = None;
                        any_item_dash_col = None;
                    }
                    None => {
                        any_key_col = None;
                    }
                    Some(_) => {}
                }
            } else if let Some(dcol) = any_item_dash_col {
                if indent <= dcol || indent <= acol {
                    any_key_col = None;
                    any_item_dash_col = None;
                }
            } else {
                any_unusable = true;
                any_key_col = None;
            }
        }

        if after_dash.trim().is_empty() {
            idx += 1;
            continue;
        }
        let Some((k_raw, v_raw)) = after_dash.trim_start().split_once(':') else {
            return Err(ScanFallbackReason::NoAnchor);
        };
        let key = k_raw.trim();
        if key.starts_with('"') || key.starts_with('\'') {
            return Err(ScanFallbackReason::NoAnchor);
        }
        if matches!(
            key,
            "fix"
                | "rewriters"
                | "files"
                | "ignores"
                | "transform"
                | "utils"
                | "matches"
                | "selector"
        ) {
            return Err(ScanFallbackReason::RewriteOrCfg);
        }

        let vt = v_raw.trim();
        if vt.starts_with('{') || vt.starts_with('[') {
            let harmless_meta = matches!(key, "metadata" | "tags" | "labels" | "constraints")
                && ((vt.starts_with('{') && vt.ends_with('}'))
                    || (vt.starts_with('[') && vt.ends_with(']')));
            if !harmless_meta {
                return Err(ScanFallbackReason::NoAnchor);
            }
            idx += 1;
            continue;
        }

        if matches!(vt, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
            let (blk, next_j) = read_block_scalar(key_col, idx + 1, vt.starts_with('>'));
            let capture_pat = key == "pattern" || (in_pattern_obj.is_some() && key == "context");
            if capture_pat && not_key_col.is_none() && !blk.is_empty() {
                if any_key_col.is_some() && any_branch_count > 0 {
                    any_branch_pats.push((any_branch_count - 1, blk));
                } else if any_key_col.is_none() {
                    conj_pats.push(blk);
                }
            }
            idx = next_j;
            continue;
        }

        if matches!(key, "message" | "note") && vt.is_empty() {
            let mut j = idx + 1;
            while j < lines.len() {
                let bl = lines[j];
                if bl.trim().is_empty() || (bl.len() - bl.trim_start().len()) > key_col {
                    j += 1;
                } else {
                    break;
                }
            }
            idx = j;
            continue;
        }

        if key == "language" {
            if lang_out.is_some() {
                return Err(ScanFallbackReason::RewriteOrCfg);
            }
            lang_out = Some(unquote_yaml_scalar(v_raw).ok_or(ScanFallbackReason::NoAnchor)?);
        } else if key == "not" {
            if !vt.is_empty() {
                return Err(ScanFallbackReason::NoAnchor);
            }
            if not_key_col.is_none() {
                not_key_col = Some(key_col);
            }
        } else if key == "any" && not_key_col.is_none() {
            if !vt.is_empty() || saw_any {
                any_unusable = true;
            } else {
                saw_any = true;
                any_key_col = Some(key_col);
                any_item_dash_col = None;
            }
        } else if key == "pattern" {
            if vt.is_empty() {
                in_pattern_obj = Some(key_col);
            } else if not_key_col.is_none() {
                let p = unquote_yaml_scalar(v_raw).ok_or(ScanFallbackReason::NoAnchor)?;
                if any_key_col.is_some() && any_branch_count > 0 {
                    any_branch_pats.push((any_branch_count - 1, p));
                } else if any_key_col.is_none() {
                    conj_pats.push(p);
                }
            }
        } else if in_pattern_obj.is_some() && key == "context" && not_key_col.is_none() {
            let p = unquote_yaml_scalar(v_raw).ok_or(ScanFallbackReason::NoAnchor)?;
            if any_key_col.is_some() && any_branch_count > 0 {
                any_branch_pats.push((any_branch_count - 1, p));
            } else if any_key_col.is_none() {
                conj_pats.push(p);
            }
        }
        idx += 1;
    }

    let l = lang_out.ok_or(ScanFallbackReason::NoAnchor)?;
    if is_markdown_or_html_ast_lang(&l) {
        return Err(ScanFallbackReason::RewriteOrCfg);
    }

    let mut best_conj: Option<(&str, &str)> = None;
    for cp in &conj_pats {
        if let Some(anc) = extract_ast_anchor(cp, Some(&l))
            && best_conj.is_none_or(|(_, prev_a)| anc.len() > prev_a.len())
        {
            best_conj = Some((cp.as_str(), anc));
        }
    }
    if let Some((cp, anc)) = best_conj {
        let single_p = (conj_pats.len() == 1 && !saw_any).then(|| cp.to_string());
        return Ok((l, single_p, vec![anc.to_string()]));
    }

    if saw_any && !any_unusable && (1..=16).contains(&any_branch_count) {
        let mut branch_ancs: Vec<String> = Vec::with_capacity(any_branch_count);
        for b_idx in 0..any_branch_count {
            let mut best_b: Option<&str> = None;
            for (bi, bp) in &any_branch_pats {
                if *bi == b_idx
                    && let Some(anc) = extract_ast_anchor(bp, Some(&l))
                    && best_b.is_none_or(|prev| anc.len() > prev.len())
                {
                    best_b = Some(anc);
                }
            }
            let Some(chosen) = best_b else {
                return Err(ScanFallbackReason::NoAnchor);
            };
            if !branch_ancs.iter().any(|x| x == chosen) {
                branch_ancs.push(chosen.to_string());
            }
        }
        return Ok((l, None, branch_ancs));
    }

    Err(ScanFallbackReason::NoAnchor)
}

fn extract_scan_rules(yaml: &str) -> Result<ParsedScanRules, ScanFallbackReason> {
    let trimmed = yaml.trim();
    if trimmed.is_empty() {
        return Err(ScanFallbackReason::NoAnchor);
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return parse_json_inline_rule(trimmed);
    }

    let all_lines: Vec<&str> = yaml.lines().collect();
    let mut docs: Vec<&[&str]> = Vec::new();
    let mut doc_start = 0usize;
    for (li, &ln) in all_lines.iter().enumerate() {
        let t = ln.trim();
        if t == "---" {
            let seg = &all_lines[doc_start..li];
            if seg.iter().any(|r| !r.trim().is_empty() && !r.trim().starts_with('#')) {
                docs.push(seg);
            }
            doc_start = li + 1;
        } else if t.starts_with("---") {
            return Err(ScanFallbackReason::RewriteOrCfg);
        }
    }
    let tail = &all_lines[doc_start..];
    if tail.iter().any(|r| !r.trim().is_empty() && !r.trim().starts_with('#')) {
        docs.push(tail);
    }
    if docs.is_empty() || docs.len() > 16 {
        return Err(ScanFallbackReason::RewriteOrCfg);
    }

    let mut union_anchors: Vec<String> = Vec::new();
    let mut uniform_lang: Option<String> = None;
    let mut lang_mismatch = false;
    let mut any_sql = false;
    let mut single_lang_pat: Option<(String, String)> = None;

    for (di, doc) in docs.iter().enumerate() {
        let (dl, single_p, d_ancs) = extract_yaml_doc_anchors(doc)?;
        any_sql |= is_sql_ast_lang(&dl);
        if di == 0
            && docs.len() == 1
            && let Some(sp) = single_p
        {
            single_lang_pat = Some((dl.clone(), sp));
        }
        match uniform_lang {
            None if !lang_mismatch => uniform_lang = Some(dl),
            Some(ref prev) if prev.eq_ignore_ascii_case(&dl) => {}
            _ => {
                uniform_lang = None;
                lang_mismatch = true;
            }
        }
        for a in d_ancs {
            if any_sql {
                if !union_anchors.iter().any(|x| x.eq_ignore_ascii_case(&a)) {
                    union_anchors.push(a);
                }
            } else if !union_anchors.contains(&a) {
                union_anchors.push(a);
            }
        }
        if union_anchors.len() > 16 {
            return Err(ScanFallbackReason::NoAnchor);
        }
    }
    if union_anchors.is_empty() {
        return Err(ScanFallbackReason::NoAnchor);
    }
    Ok(ParsedScanRules { single_lang_pat, uniform_lang, any_sql, anchors: union_anchors })
}

fn has_ancestor_sgconfig(start: &Path) -> bool {
    let mut cur = Some(start);
    while let Some(d) = cur {
        if d.join("sgconfig.yml").exists() || d.join("sgconfig.yaml").exists() {
            return true;
        }
        cur = d.parent();
    }
    false
}

fn consume_json_style_arg(
    raw_args: &[String],
    cur_idx: &mut usize,
    forwarded: &mut Vec<String>,
) -> String {
    if let Some(next) = raw_args.get(*cur_idx + 1).map(String::as_str)
        && matches!(next, "pretty" | "stream" | "compact")
        && !Path::new(next).exists()
    {
        *cur_idx += 1;
        forwarded.push(format!("--json={next}"));
        next.to_string()
    } else {
        forwarded.push("--json".to_string());
        "pretty".to_string()
    }
}

pub(super) fn run_ast_grep(raw_args: &[String]) -> i32 {
    let t0 = Instant::now();
    if raw_args.is_empty() {
        return fallback_or_err(ShimKind::AstGrep, raw_args);
    }

    let mut idx = 0usize;
    let mut is_scan_mode = false;
    let mut forwarded: Vec<String> = Vec::with_capacity(raw_args.len() + 4);
    let mut pattern: Option<String> = None;
    let mut lang: Option<String> = None;
    let mut scan_parsed: Option<ParsedScanRules> = None;
    let mut json_style: Option<String> = None;
    let mut target_paths: Vec<String> = Vec::new();

    if raw_args[0] == "run" {
        forwarded.push("run".to_string());
        idx = 1;
    } else if raw_args[0] == "scan" {
        is_scan_mode = true;
        forwarded.push("scan".to_string());
        enum ScanRuleSrc {
            Inline(String),
            File(String),
        }
        let mut rule_src: Option<ScanRuleSrc> = None;
        let mut end_scan_opts = false;
        let mut si = 1usize;
        while si < raw_args.len() {
            let a = raw_args[si].as_str();
            if end_scan_opts {
                target_paths.push(raw_args[si].clone());
                si += 1;
                continue;
            }
            match a {
                "--" => end_scan_opts = true,
                "-h" | "--help" | "-V" | "--version" => {
                    return fallback_or_err(ShimKind::AstGrep, raw_args);
                }
                "-U" | "--update-all" | "-i" | "--interactive" | "--stdin" | "-c" | "--config"
                | "--filter" | "--follow" | "--no-ignore" | "--globs" | "--inspect"
                | "--custom-languages" => {
                    let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                    maybe_record_shim_query(
                        false,
                        0,
                        512,
                        512,
                        t0.elapsed().as_micros() as u64,
                        TelemetryKind::ShimAstGrepFbRewriteCfg,
                    );
                    return rc;
                }
                _ if a.starts_with("--config=")
                    || a.starts_with("--filter=")
                    || a.starts_with("--no-ignore=")
                    || a.starts_with("--globs=")
                    || a.starts_with("--inspect=")
                    || a.starts_with("--custom-languages=") =>
                {
                    let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                    maybe_record_shim_query(
                        false,
                        0,
                        512,
                        512,
                        t0.elapsed().as_micros() as u64,
                        TelemetryKind::ShimAstGrepFbRewriteCfg,
                    );
                    return rc;
                }
                "--inline-rules" => {
                    si += 1;
                    let Some(v) = raw_args.get(si) else {
                        return fallback_or_err(ShimKind::AstGrep, raw_args);
                    };
                    if rule_src.is_some() {
                        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                        maybe_record_shim_query(
                            false,
                            0,
                            512,
                            512,
                            t0.elapsed().as_micros() as u64,
                            TelemetryKind::ShimAstGrepFbRewriteCfg,
                        );
                        return rc;
                    }
                    rule_src = Some(ScanRuleSrc::Inline(v.clone()));
                    forwarded.push(a.to_string());
                    forwarded.push(v.clone());
                }
                _ if a.starts_with("--inline-rules=") => {
                    if rule_src.is_some() {
                        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                        maybe_record_shim_query(
                            false,
                            0,
                            512,
                            512,
                            t0.elapsed().as_micros() as u64,
                            TelemetryKind::ShimAstGrepFbRewriteCfg,
                        );
                        return rc;
                    }
                    rule_src = Some(ScanRuleSrc::Inline(a["--inline-rules=".len()..].to_string()));
                    forwarded.push(a.to_string());
                }
                "-r" | "--rule" => {
                    si += 1;
                    let Some(v) = raw_args.get(si) else {
                        return fallback_or_err(ShimKind::AstGrep, raw_args);
                    };
                    if rule_src.is_some() {
                        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                        maybe_record_shim_query(
                            false,
                            0,
                            512,
                            512,
                            t0.elapsed().as_micros() as u64,
                            TelemetryKind::ShimAstGrepFbRewriteCfg,
                        );
                        return rc;
                    }
                    rule_src = Some(ScanRuleSrc::File(v.clone()));
                    forwarded.push(a.to_string());
                    forwarded.push(v.clone());
                }
                _ if a.starts_with("--rule=") => {
                    if rule_src.is_some() {
                        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                        maybe_record_shim_query(
                            false,
                            0,
                            512,
                            512,
                            t0.elapsed().as_micros() as u64,
                            TelemetryKind::ShimAstGrepFbRewriteCfg,
                        );
                        return rc;
                    }
                    rule_src = Some(ScanRuleSrc::File(a["--rule=".len()..].to_string()));
                    forwarded.push(a.to_string());
                }
                "--json" => {
                    json_style = Some(consume_json_style_arg(raw_args, &mut si, &mut forwarded));
                }
                _ if a.starts_with("--json=") => {
                    json_style = Some(a["--json=".len()..].to_string());
                    forwarded.push(a.to_string());
                }
                "--include-metadata"
                | "--files-with-matches"
                | "--error"
                | "--warning"
                | "--info"
                | "--hint"
                | "--off" => forwarded.push(a.to_string()),
                "--format" | "--report-style" | "--color" | "-j" | "--threads" | "-A"
                | "--after" | "-B" | "--before" | "-C" | "--context" | "--max-results"
                | "--min-severity" => {
                    si += 1;
                    let Some(v) = raw_args.get(si) else {
                        return fallback_or_err(ShimKind::AstGrep, raw_args);
                    };
                    forwarded.push(a.to_string());
                    forwarded.push(v.clone());
                }
                _ if a.starts_with("--format=")
                    || a.starts_with("--report-style=")
                    || a.starts_with("--color=")
                    || a.starts_with("--threads=")
                    || a.starts_with("--after=")
                    || a.starts_with("--before=")
                    || a.starts_with("--context=")
                    || a.starts_with("--max-results=")
                    || a.starts_with("--min-severity=")
                    || a.starts_with("--error=")
                    || a.starts_with("--warning=")
                    || a.starts_with("--info=")
                    || a.starts_with("--hint=")
                    || a.starts_with("--off=") =>
                {
                    forwarded.push(a.to_string());
                }
                _ if a.starts_with('-') => {
                    let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                    maybe_record_shim_query(
                        false,
                        0,
                        512,
                        512,
                        t0.elapsed().as_micros() as u64,
                        TelemetryKind::ShimAstGrepFbFlag,
                    );
                    return rc;
                }
                _ => target_paths.push(raw_args[si].clone()),
            }
            si += 1;
        }
        // Single/pair file targets already run in <5 ms on stock `ast-grep` without rule parsing.
        if rule_src.is_some()
            && !target_paths.is_empty()
            && target_paths.len() <= 2
            && target_paths.iter().all(|p| Path::new(p).is_file())
        {
            let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
            maybe_record_shim_query(
                false,
                0,
                256,
                256,
                t0.elapsed().as_micros() as u64,
                TelemetryKind::ShimAstGrepSmallFiles,
            );
            return rc;
        }
        let yaml_res = match rule_src {
            Some(ScanRuleSrc::Inline(y)) => Ok(y),
            Some(ScanRuleSrc::File(p)) => read_source_bounded(Path::new(&p), 65_536)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or(ScanFallbackReason::RewriteOrCfg),
            None => Err(ScanFallbackReason::RewriteOrCfg),
        };
        match yaml_res.and_then(|y| extract_scan_rules(&y)) {
            Ok(parsed) => {
                if let Some((ref sl, ref sp)) = parsed.single_lang_pat {
                    lang = Some(sl.clone());
                    pattern = Some(sp.clone());
                } else {
                    lang = parsed.uniform_lang.clone();
                }
                scan_parsed = Some(parsed);
            }
            Err(reason) => {
                let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                let fb_kind = match reason {
                    ScanFallbackReason::RewriteOrCfg => TelemetryKind::ShimAstGrepFbRewriteCfg,
                    ScanFallbackReason::NoAnchor => TelemetryKind::ShimAstGrepFbNoAnchor,
                };
                maybe_record_shim_query(
                    false,
                    0,
                    512,
                    512,
                    t0.elapsed().as_micros() as u64,
                    fb_kind,
                );
                return rc;
            }
        }
        idx = raw_args.len();
    } else if matches!(
        raw_args[0].as_str(),
        "test" | "new" | "lsp" | "outline" | "completions" | "help"
    ) {
        let track = raw_args[0] == "outline";
        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
        if track {
            maybe_record_shim_query(
                false,
                0,
                512,
                512,
                t0.elapsed().as_micros() as u64,
                TelemetryKind::ShimAstGrepFbSubcmd,
            );
        }
        return rc;
    }

    let mut end_opts = false;

    while idx < raw_args.len() {
        let a = raw_args[idx].as_str();
        if end_opts {
            target_paths.push(raw_args[idx].clone());
            idx += 1;
            continue;
        }
        match a {
            "--" => end_opts = true,
            "-h" | "--help" | "-V" | "--version" => {
                return fallback_or_err(ShimKind::AstGrep, raw_args);
            }
            "-r" | "--rewrite" | "-i" | "--interactive" | "-U" | "--update-all" | "--stdin"
            | "-c" | "--config" | "--custom-languages" | "--follow" | "--no-ignore" | "--globs"
            | "--debug-query" | "--inspect" | "--strictness" => {
                let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                maybe_record_shim_query(
                    false,
                    0,
                    512,
                    512,
                    t0.elapsed().as_micros() as u64,
                    TelemetryKind::ShimAstGrepFbRewriteCfg,
                );
                return rc;
            }
            _ if a.starts_with("--rewrite=")
                || a.starts_with("--config=")
                || a.starts_with("--custom-languages=")
                || a.starts_with("--no-ignore=")
                || a.starts_with("--globs=")
                || a.starts_with("--debug-query=")
                || a.starts_with("--inspect=")
                || a.starts_with("--strictness=") =>
            {
                let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                maybe_record_shim_query(
                    false,
                    0,
                    512,
                    512,
                    t0.elapsed().as_micros() as u64,
                    TelemetryKind::ShimAstGrepFbRewriteCfg,
                );
                return rc;
            }
            "-p" | "--pattern" => {
                idx += 1;
                let Some(v) = raw_args.get(idx) else {
                    return fallback_or_err(ShimKind::AstGrep, raw_args);
                };
                if pattern.is_some() {
                    let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                    maybe_record_shim_query(
                        false,
                        0,
                        512,
                        512,
                        t0.elapsed().as_micros() as u64,
                        TelemetryKind::ShimAstGrepFbFlag,
                    );
                    return rc;
                }
                pattern = Some(v.clone());
                forwarded.push(a.to_string());
                forwarded.push(v.clone());
            }
            _ if a.starts_with("--pattern=") => {
                if pattern.is_some() {
                    let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                    maybe_record_shim_query(
                        false,
                        0,
                        512,
                        512,
                        t0.elapsed().as_micros() as u64,
                        TelemetryKind::ShimAstGrepFbFlag,
                    );
                    return rc;
                }
                pattern = Some(a["--pattern=".len()..].to_string());
                forwarded.push(a.to_string());
            }
            "-l" | "--lang" => {
                idx += 1;
                let Some(v) = raw_args.get(idx) else {
                    return fallback_or_err(ShimKind::AstGrep, raw_args);
                };
                lang = Some(v.clone());
                forwarded.push(a.to_string());
                forwarded.push(v.clone());
            }
            _ if a.starts_with("--lang=") => {
                lang = Some(a["--lang=".len()..].to_string());
                forwarded.push(a.to_string());
            }
            "--json" => {
                json_style = Some(consume_json_style_arg(raw_args, &mut idx, &mut forwarded));
            }
            _ if a.starts_with("--json=") => {
                json_style = Some(a["--json=".len()..].to_string());
                forwarded.push(a.to_string());
            }
            "--files-with-matches" => forwarded.push(a.to_string()),
            "--selector" => {
                let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                maybe_record_shim_query(
                    false,
                    0,
                    512,
                    512,
                    t0.elapsed().as_micros() as u64,
                    TelemetryKind::ShimAstGrepFbRewriteCfg,
                );
                return rc;
            }
            _ if a.starts_with("--selector=") => {
                let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                maybe_record_shim_query(
                    false,
                    0,
                    512,
                    512,
                    t0.elapsed().as_micros() as u64,
                    TelemetryKind::ShimAstGrepFbRewriteCfg,
                );
                return rc;
            }
            "-k" | "--kind" | "-j" | "--threads" | "--color" | "--heading" | "-A" | "--after"
            | "-B" | "--before" | "-C" | "--context" => {
                idx += 1;
                let Some(v) = raw_args.get(idx) else {
                    return fallback_or_err(ShimKind::AstGrep, raw_args);
                };
                forwarded.push(a.to_string());
                forwarded.push(v.clone());
            }
            _ if a.starts_with("--kind=")
                || a.starts_with("--threads=")
                || a.starts_with("--color=")
                || a.starts_with("--heading=")
                || a.starts_with("--after=")
                || a.starts_with("--before=")
                || a.starts_with("--context=") =>
            {
                forwarded.push(a.to_string());
            }
            _ if a.starts_with('-') => {
                let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
                maybe_record_shim_query(
                    false,
                    0,
                    512,
                    512,
                    t0.elapsed().as_micros() as u64,
                    TelemetryKind::ShimAstGrepFbFlag,
                );
                return rc;
            }
            _ => target_paths.push(raw_args[idx].clone()),
        }
        idx += 1;
    }

    if !is_scan_mode && pattern.is_none() {
        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
        maybe_record_shim_query(
            false,
            0,
            512,
            512,
            t0.elapsed().as_micros() as u64,
            TelemetryKind::ShimAstGrepFbFlag,
        );
        return rc;
    }
    let Ok(cwd) = std::env::current_dir() else {
        return fallback_or_err(ShimKind::AstGrep, raw_args);
    };
    let index_base = if let Some(tp0) = target_paths.first() {
        let p = Path::new(tp0);
        let joined = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
        if joined.is_file() { joined.parent().unwrap_or(&cwd).to_path_buf() } else { joined }
    } else {
        cwd.clone()
    };
    if (target_paths.is_empty() && sys::is_umbrella_dir(&cwd))
        || sys::is_umbrella_dir(&index_base)
        || has_ancestor_sgconfig(&cwd)
        || has_ancestor_sgconfig(&index_base)
    {
        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
        maybe_record_shim_query(
            false,
            0,
            512,
            512,
            t0.elapsed().as_micros() as u64,
            TelemetryKind::ShimAstGrepFbRewriteCfg,
        );
        return rc;
    }
    if let Some(ref l) = lang
        && is_markdown_or_html_ast_lang(l)
    {
        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
        maybe_record_shim_query(
            false,
            0,
            512,
            512,
            t0.elapsed().as_micros() as u64,
            TelemetryKind::ShimAstGrepFbRewriteCfg,
        );
        return rc;
    }
    // Without `-l`, ast-grep also parses Markdown files where `$` wildcards match prose lines.
    if !is_scan_mode && lang.is_none() && pattern.as_deref().is_some_and(|p| p.contains('$')) {
        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
        maybe_record_shim_query(
            false,
            0,
            512,
            512,
            t0.elapsed().as_micros() as u64,
            TelemetryKind::ShimAstGrepFbDollarNoLang,
        );
        return rc;
    }
    // If the caller already passed specific files (<= 2 non-directory files), stock ast-grep is already <5 ms.
    if !target_paths.is_empty()
        && target_paths.len() <= 2
        && target_paths.iter().all(|p| Path::new(p).is_file())
    {
        let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
        maybe_record_shim_query(
            false,
            0,
            256,
            256,
            t0.elapsed().as_micros() as u64,
            TelemetryKind::ShimAstGrepSmallFiles,
        );
        return rc;
    }

    let max_candidates: usize = if cfg!(unix) { 512 } else { 256 };
    let mut rebuilt = false;
    let mut pool_hits = 0usize;
    let mut est_raw_bytes = 32_768usize;
    let mut narrowed: Option<Vec<String>> = None;
    let mut used_idx = false;
    let mut over_cap = false;
    let no_ext_grep = std::env::var_os("ZMAP_NO_GREP_FOR_TEST").is_some_and(|v| v == "1");
    let zrg_bin = if no_ext_grep {
        None
    } else {
        find_in_search_paths(&["zrg"], true, sys::is_executable_file)
    };
    let grep_bin = if no_ext_grep {
        None
    } else {
        zrg_bin.clone().or_else(|| find_in_search_paths(&["rg"], true, sys::is_executable_file))
    };
    let is_sql = scan_parsed.as_ref().is_some_and(|sp| sp.any_sql)
        || lang.as_deref().is_some_and(is_sql_ast_lang);

    let warm_zmi_bytes = crate::git::discover_workspace(&index_base)
        .ok()
        .and_then(|ws| crate::index::cache_paths_for_in(&ws, None).ok())
        .and_then(|cp| fs::metadata(&cp.index_path).ok())
        .filter(|m| m.is_file())
        .map(|m| m.len());
    let warm_zmi_small = warm_zmi_bytes.is_some_and(|sz| grep_bin.is_none() || sz <= (8 << 20));

    // Tier 1A: Sub-0.2ms in-process ZMAPIDX1 declaration lookup when a warm `.zmi` (`<= 8 MiB`) exists,
    // OR standalone build+lookup (~1-4 ms) when `zrg` is not installed.
    let allow_idx_tier = zrg_bin.is_none() || warm_zmi_small;
    if allow_idx_tier
        && let (Some(l), Some(pat_s)) = (lang.as_deref(), pattern.as_deref())
        && let Some((langs, decl_id)) = decl_ident_from_pattern(l, pat_s)
        && let Ok(cwd_canon) = fs::canonicalize(&cwd)
        && let Ok(opened) = open_or_build_index(&index_base, false)
        && (if target_paths.is_empty() {
            cwd_canon.starts_with(&opened.ws.root)
        } else {
            target_paths.iter().all(|tp| {
                let p = Path::new(tp);
                let j = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
                fs::canonicalize(j).is_ok_and(|c| c.starts_with(&opened.ws.root))
            })
        })
        && !opened.ws.root.join("sgconfig.yml").exists()
        && !opened.ws.root.join("sgconfig.yaml").exists()
    {
        rebuilt = opened.rebuilt;
        pool_hits = opened.build_stats.as_ref().map_or(0, |b| b.pool_hits);
        est_raw_bytes = (opened.index.file_count() as usize).saturating_mul(3200).min(98_304);
        let has_vendor = opened.ws.root.join("vendor").exists() || cwd.join("vendor").exists();
        let scope_prefixes: Option<Vec<PathBuf>> = if target_paths.is_empty() {
            Some(vec![cwd_canon.clone()])
        } else {
            target_paths
                .iter()
                .map(|tp| {
                    let p = Path::new(tp);
                    fs::canonicalize(if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) })
                        .ok()
                })
                .collect()
        };
        let mut sym_ids = Vec::new();
        if let Some(prefixes) = scope_prefixes
            && opened.index.lookup_syms_by_name(decl_id, &mut sym_ids).is_ok()
        {
            let mut files: Vec<String> = Vec::new();
            let mut ok = true;
            for sid in sym_ids {
                let Ok(dsym) = opened.index.sym(sid) else {
                    ok = false;
                    break;
                };
                let Ok(df) = opened.index.file(dsym.file_id) else {
                    ok = false;
                    break;
                };
                if !langs.contains(&df.lang_enum()) {
                    continue;
                }
                let Ok(rel_ws) = opened.index.str_span(df.path) else {
                    ok = false;
                    break;
                };
                let abs_f = opened.ws.root.join(rel_ws);
                if !prefixes.iter().any(|pfx| abs_f == *pfx || abs_f.starts_with(pfx)) {
                    continue;
                }
                let disp = abs_f
                    .strip_prefix(&cwd_canon)
                    .map(|r| normalize_shim_path(&r.to_string_lossy()))
                    .unwrap_or_else(|_| normalize_shim_path(&abs_f.to_string_lossy()));
                if !files.contains(&disp) {
                    files.push(disp);
                }
            }
            if ok && !has_vendor && (!files.is_empty() || grep_bin.is_none()) {
                if files.len() <= max_candidates {
                    used_idx = true;
                    narrowed = Some(files);
                } else {
                    over_cap = true;
                }
            }
        }
    }

    let anchors: Vec<String> = if let Some(ref sp) = scan_parsed {
        sp.anchors.clone()
    } else if let Some(ref pat_s) = pattern
        && let Some(anc) = extract_ast_anchor(pat_s, lang.as_deref())
    {
        vec![anc.to_string()]
    } else {
        Vec::new()
    };

    // Tier 1B / 3: Zero-fork in-process SIMD literal anchor pre-filter across ZMAPIDX1-indexed files!
    // Runs BEFORE spawning an external `zrg`/`rg` process whenever a warm `.zmi` (`<= 8 MiB`) already
    // exists on a `<= 512`-file workspace, OR up to `8,192` files when neither `zrg` nor `rg` is installed.
    let file_cap_for_inproc: u32 = if grep_bin.is_none() { 8192 } else { 512 };
    if narrowed.is_none()
        && !over_cap
        && !anchors.is_empty()
        && (warm_zmi_small || grep_bin.is_none())
        && let Some(l) = lang.as_deref()
    {
        let lang_low = l.to_ascii_lowercase();
        let supported = matches!(
            lang_low.as_str(),
            "rs" | "rust"
                | "py"
                | "python"
                | "go"
                | "golang"
                | "ts"
                | "typescript"
                | "js"
                | "javascript"
                | "mjs"
                | "cjs"
                | "tsx"
                | "jsx"
                | "java"
                | "sol"
                | "solidity"
                | "sql"
                | "postgres"
                | "postgresql"
                | "sqlite"
                | "mysql"
                | "c"
                | "cpp"
                | "c++"
                | "cxx"
                | "cc"
                | "hpp"
        );
        if supported
            && let Ok(cwd_canon) = fs::canonicalize(&cwd)
            && let Ok(opened) = open_or_build_index(&index_base, false)
            && (if target_paths.is_empty() {
                cwd_canon.starts_with(&opened.ws.root)
            } else {
                target_paths.iter().all(|tp| {
                    let p = Path::new(tp);
                    let j = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
                    fs::canonicalize(j).is_ok_and(|c| c.starts_with(&opened.ws.root))
                })
            })
            && !opened.ws.root.join("sgconfig.yml").exists()
            && !opened.ws.root.join("sgconfig.yaml").exists()
            && !opened.ws.root.join("vendor").exists()
            && !cwd.join("vendor").exists()
            && opened.index.file_count() <= file_cap_for_inproc
        {
            rebuilt = rebuilt || opened.rebuilt;
            pool_hits = pool_hits.max(opened.build_stats.as_ref().map_or(0, |b| b.pool_hits));
            est_raw_bytes = (opened.index.file_count() as usize).saturating_mul(3200).min(98_304);
            let scope_prefixes: Option<Vec<PathBuf>> = if target_paths.is_empty() {
                Some(vec![cwd_canon.clone()])
            } else {
                target_paths
                    .iter()
                    .map(|tp| {
                        let p = Path::new(tp);
                        fs::canonicalize(if p.is_absolute() {
                            p.to_path_buf()
                        } else {
                            cwd.join(p)
                        })
                        .ok()
                    })
                    .collect()
            };
            if let Some(prefixes) = scope_prefixes {
                let root_h = RootDirHandle::open(&opened.ws.root);
                let mut dir_cache = ParentDirFdCache::new();
                let mut read_buf = Vec::new();
                let mut files: Vec<String> = Vec::new();
                let mut ok = true;
                for fid in 0..opened.index.file_count() {
                    let Ok(df) = opened.index.file(fid) else {
                        ok = false;
                        break;
                    };
                    let Ok(rel_ws) = opened.index.str_span(df.path) else {
                        ok = false;
                        break;
                    };
                    if !matches_standalone_ast_lang(&lang_low, df.lang_enum(), rel_ws) {
                        continue;
                    }
                    let abs_f = opened.ws.root.join(rel_ws);
                    if !prefixes.iter().any(|pfx| abs_f == *pfx || abs_f.starts_with(pfx)) {
                        continue;
                    }
                    if dir_cache
                        .read_rel_with_hint(
                            &root_h,
                            rel_ws,
                            None,
                            MAX_SOURCE_FILE_BYTES,
                            &mut read_buf,
                        )
                        .is_err()
                    {
                        ok = false;
                        break;
                    }
                    let hit = anchors.iter().any(|anc| {
                        if is_sql {
                            contains_ascii_icase(&read_buf, anc.as_bytes())
                        } else {
                            sys::contains_subslice(&read_buf, anc.as_bytes())
                        }
                    });
                    if hit {
                        let disp = abs_f
                            .strip_prefix(&cwd_canon)
                            .map(|r| normalize_shim_path(&r.to_string_lossy()))
                            .unwrap_or_else(|_| normalize_shim_path(&abs_f.to_string_lossy()));
                        files.push(disp);
                        if files.len() > max_candidates {
                            break;
                        }
                    }
                }
                if ok {
                    if files.len() <= max_candidates {
                        used_idx = true;
                        narrowed = Some(files);
                    } else {
                        over_cap = true;
                    }
                }
            }
        }
    }

    // Tier 2: Companion `zrg` trigram literal pre-filter (~5-10 ms on >512-file monorepos or cold dirs),
    // falling back to `rg` when `zrg` is absent so empty/nested/vendor queries stay fast and sound.
    if narrowed.is_none()
        && !over_cap
        && !anchors.is_empty()
        && let Some(ref bin) = grep_bin
    {
        let mut cmd = Command::new(bin);
        cmd.args(["--no-config", "--color=never", "--no-messages", "-l", "-F"]);
        if is_sql {
            cmd.arg("-i");
        }
        for anc in &anchors {
            cmd.args(["-e", anc.as_str()]);
        }
        cmd.arg("--");
        if target_paths.is_empty() {
            cmd.arg(".");
        } else {
            cmd.args(&target_paths);
        }
        if let Ok(out) = cmd.stdin(Stdio::null()).stderr(Stdio::null()).output() {
            match out.status.code() {
                Some(1) if out.stdout.is_empty() => {
                    narrowed = Some(Vec::new());
                }
                Some(0) => {
                    let s = String::from_utf8_lossy(&out.stdout);
                    let mut files: Vec<String> = Vec::new();
                    for line in s.lines() {
                        let norm = normalize_shim_path(line.trim_end_matches('\r'));
                        let clean = norm.strip_prefix("./").unwrap_or(&norm);
                        if !clean.is_empty() {
                            files.push(clean.to_string());
                            if files.len() > max_candidates {
                                break;
                            }
                        }
                    }
                    if files.len() <= max_candidates {
                        narrowed = Some(files);
                    } else {
                        over_cap = true;
                    }
                }
                _ => {}
            }
        }
    }

    match narrowed {
        Some(files) if files.is_empty() => {
            let mut emitted = 0usize;
            if matches!(json_style.as_deref(), Some("pretty" | "compact")) {
                let _ = io::stdout().write_all(b"[]\n");
                let _ = io::stdout().flush();
                emitted = 3;
            }
            maybe_record_shim_query(
                rebuilt,
                pool_hits,
                emitted,
                est_raw_bytes,
                t0.elapsed().as_micros() as u64,
                TelemetryKind::ShimAstGrepEmpty,
            );
            if is_scan_mode { 0 } else { 1 }
        }
        Some(files) => {
            let mut exec_args = forwarded;
            exec_args.push("--".to_string());
            exec_args.extend(files.iter().cloned());
            let rc = fallback_or_err(ShimKind::AstGrep, &exec_args);
            maybe_record_shim_query(
                rebuilt,
                pool_hits,
                files.len().saturating_mul(160),
                est_raw_bytes,
                t0.elapsed().as_micros() as u64,
                if used_idx {
                    TelemetryKind::ShimAstGrepNarrowedIdx
                } else {
                    TelemetryKind::ShimAstGrepNarrowedZrg
                },
            );
            rc
        }
        None => {
            let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
            let fb_kind = if over_cap {
                TelemetryKind::ShimAstGrepFbOverCap
            } else if anchors.is_empty() {
                TelemetryKind::ShimAstGrepFbNoAnchor
            } else {
                TelemetryKind::ShimAstGrepFbRewriteCfg
            };
            maybe_record_shim_query(
                rebuilt,
                pool_hits,
                512,
                512,
                t0.elapsed().as_micros() as u64,
                fb_kind,
            );
            rc
        }
    }
}
