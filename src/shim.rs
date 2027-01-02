//! Drop-in `ctags`, `etags`, and `readtags` compatibility shim backed by `zmap`'s SIMD scanner
//! and authenticated `ZMAPIDX1` workspace index, with zero-byte-emitted fallback to Universal Ctags.

use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    fs,
    io::{self, BufWriter, IsTerminal, Read as _, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

use crate::{
    index::{open_or_build_index, rebuild_after_corruption},
    model::{Lang, ParsedUnit, SYM_FLAG_ENUM_VARIANT, SymKind},
    scan::{ScannerScratch, scan_source},
    simd::{active_tier, build_line_offsets},
    stats::{TelemetryKind, maybe_record_shim_query},
    sys::{
        self, MAX_SOURCE_FILE_BYTES, ParentDirFdCache, RootDirHandle, json_escape_into,
        read_source_bounded, read_source_bounded_into,
    },
    wrapper::{ShimKind, exec_fallback, find_in_search_paths, find_real_tool, is_bypass_enabled},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum TagsFormat {
    ViTags,
    Etags,
    Xref,
    JsonLines,
}

pub(crate) fn run_shim(kind: ShimKind, raw_args: &[String]) -> i32 {
    if is_bypass_enabled() {
        return exec_fallback(kind, raw_args).unwrap_or(127);
    }
    crate::self_update::maybe_spawn_background_autoupdate();
    if let Some(rc) = maybe_handle_shim_version_or_help(kind, raw_args) {
        return rc;
    }
    match kind {
        ShimKind::Ctags => run_ctags_or_etags(false, raw_args),
        ShimKind::Etags => run_ctags_or_etags(true, raw_args),
        ShimKind::Readtags => run_readtags(raw_args),
        ShimKind::AstGrep => run_ast_grep(raw_args),
    }
}

fn maybe_handle_shim_version_or_help(kind: ShimKind, raw_args: &[String]) -> Option<i32> {
    let mut ask_ver = false;
    let mut ask_help = false;
    for a in raw_args.iter().map(String::as_str) {
        if a == "--" {
            break;
        }
        match a {
            "-V" | "--version" => ask_ver = true,
            "-v" if matches!(kind, ShimKind::Readtags) => ask_ver = true,
            "-h" | "--help" => ask_help = true,
            _ => {}
        }
    }
    if !ask_ver && !ask_help {
        return None;
    }
    if find_real_tool(kind).is_some() {
        return Some(fallback_or_err(kind, raw_args));
    }
    const VER: &str = env!("CARGO_PKG_VERSION");
    if ask_ver {
        match kind {
            ShimKind::Ctags => println!(
                "Universal Ctags 6.1.0 (ZenMap zmap {VER} shim, +json +output-format +xpath)"
            ),
            ShimKind::Etags => println!("etags (ZenMap zmap {VER} shim)"),
            ShimKind::Readtags => println!("readtags (Universal Ctags / ZenMap zmap {VER} shim)"),
            ShimKind::AstGrep => println!("ast-grep 0.35.0 (ZenMap zmap {VER} structural shim)"),
        }
    } else {
        match kind {
            ShimKind::Ctags | ShimKind::Etags => println!(
                "Usage: {} [-R] [-e] [-x] [-n|-N] [-a] [-u] [-f <file>|-] [--output-format=json|u-ctags|etags|xref] [--languages=...] [path...]",
                if matches!(kind, ShimKind::Etags) { "etags" } else { "ctags" }
            ),
            ShimKind::Readtags => {
                println!("Usage: readtags [-t <tags>|-] [-e] [-n] [-p] [-i] (-l | [-] <name>...)")
            }
            ShimKind::AstGrep => {
                println!(
                    "Usage: ast-grep [run -p <pattern> [-l <lang>] | scan --inline-rules <yaml> | scan -r <rule.yml>] [--json[=compact|pretty|stream]] [path...]"
                )
            }
        }
    }
    Some(0)
}

fn normalize_shim_path(raw: &str) -> String {
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!("//{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    };
    if stripped.contains('\\') { stripped.replace('\\', "/") } else { stripped }
}

fn ctags_lang_bits(token: &str) -> u64 {
    const fn bit(l: Lang) -> u64 {
        1u64 << ((l as u8) & 63)
    }
    match token.trim().to_ascii_lowercase().as_str() {
        "all" | "*" => u64::MAX,
        "rust" | "rs" => bit(Lang::Rust),
        "typescript" | "ts" => bit(Lang::TypeScript) | bit(Lang::Tsx),
        "tsx" => bit(Lang::Tsx),
        "javascript" | "js" | "jsx" => bit(Lang::JavaScript) | bit(Lang::Tsx),
        "python" | "py" => bit(Lang::Python),
        "go" | "golang" => bit(Lang::Go),
        "c" => bit(Lang::C),
        "c++" | "cpp" | "cxx" => bit(Lang::Cpp),
        "java" => bit(Lang::Java),
        "solidity" | "sol" => bit(Lang::Solidity),
        "sql" => bit(Lang::Sql),
        other => {
            let ext = match other {
                "c#" | "csharp" => "cs",
                "ruby" => "rb",
                "kotlin" => "kt",
                s => s.trim_start_matches('.'),
            };
            let probe = format!("x.{ext}");
            Lang::from_path_bytes(probe.as_bytes()).map_or(0, bit)
        }
    }
}

fn apply_ctags_languages_arg(spec: &str, mask: &mut Option<u64>) {
    for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(neg) = part.strip_prefix('-') {
            let cur = mask.get_or_insert(u64::MAX);
            *cur &= !ctags_lang_bits(neg);
        } else if let Some(pos) = part.strip_prefix('+') {
            let cur = mask.get_or_insert(u64::MAX);
            *cur |= ctags_lang_bits(pos);
        } else {
            let cur = mask.get_or_insert(0);
            *cur |= ctags_lang_bits(part);
        }
    }
}

fn ctags_languages_all_supported(spec: &str) -> bool {
    let mut saw = false;
    for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        saw = true;
        let clean = part.trim_start_matches(['+', '-']);
        if ctags_lang_bits(clean) == 0 {
            return false;
        }
    }
    saw
}

fn ctags_fields_supported(spec: &str) -> bool {
    !spec.is_empty()
        && !spec.contains('*')
        && spec.bytes().all(|b| matches!(b, b'+' | b'-' | b'n' | b'k' | b'K' | b's' | b'f' | b'z'))
}

fn ctags_extras_supported(spec: &str) -> bool {
    !spec.is_empty()
        && !spec.contains('*')
        && spec.bytes().all(|b| matches!(b, b'+' | b'-' | b'q' | b'f'))
}

fn ctags_fallback(kind: ShimKind, raw_args: &[String], t0: Instant) -> i32 {
    let rc = fallback_or_err(kind, raw_args);
    maybe_record_shim_query(
        false,
        0,
        512,
        512,
        t0.elapsed().as_micros() as u64,
        TelemetryKind::ShimCtagsFallback,
    );
    rc
}

fn run_ctags_or_etags(default_etags: bool, raw_args: &[String]) -> i32 {
    let t0 = Instant::now();
    let fb_kind = if default_etags { ShimKind::Etags } else { ShimKind::Ctags };
    let mut cached_real: Option<bool> = None;
    let mut has_real = || *cached_real.get_or_insert_with(|| find_real_tool(fb_kind).is_some());

    let mut format = if default_etags { TagsFormat::Etags } else { TagsFormat::ViTags };
    let mut recursive = false;
    let mut ex_line_nums = default_etags;
    let mut out_file: Option<String> = None;
    let mut append = false;
    let mut sort_tags = true;
    let mut lang_filter: Option<u64> = None;
    let mut paths: Vec<PathBuf> = Vec::new();

    let mut end_opts = false;
    let mut i = 0usize;
    while i < raw_args.len() {
        let a = raw_args[i].as_str();
        if end_opts {
            paths.push(PathBuf::from(a));
            i += 1;
            continue;
        }
        match a {
            "--" => end_opts = true,
            "-R" | "--recurse" | "--recurse=yes" => recursive = true,
            "--recurse=no" => recursive = false,
            "-e" | "--etags" => format = TagsFormat::Etags,
            "-x" => format = TagsFormat::Xref,
            "-n" | "--excmd=number" => ex_line_nums = true,
            "-N" | "--excmd=pattern" => ex_line_nums = false,
            "-a" | "--append" | "--append=yes" => append = true,
            "--append=no" => append = false,
            "--output-format=json" => format = TagsFormat::JsonLines,
            "--output-format=u-ctags" | "--output-format=e-ctags" => format = TagsFormat::ViTags,
            "--output-format=etags" => format = TagsFormat::Etags,
            "--output-format=xref" => format = TagsFormat::Xref,
            "-f" | "-o" => {
                i += 1;
                let Some(v) = raw_args.get(i) else {
                    return ctags_fallback(fb_kind, raw_args, t0);
                };
                out_file = Some(v.clone());
            }
            _ if (a.starts_with("-f") || a.starts_with("-o")) && a.len() > 2 => {
                out_file = Some(a[2..].to_string());
            }
            _ if a.starts_with("--output=") && a.len() > "--output=".len() => {
                out_file = Some(a["--output=".len()..].to_string());
            }
            "--sort=yes" | "--sort=foldcase" => sort_tags = true,
            "--sort=no" | "-u" => sort_tags = false,
            "--totals" | "--totals=yes" | "--totals=no" => {}
            _ if a.starts_with("--languages=") => {
                let spec = &a["--languages=".len()..];
                if !ctags_languages_all_supported(spec) && has_real() {
                    return ctags_fallback(fb_kind, raw_args, t0);
                }
                apply_ctags_languages_arg(spec, &mut lang_filter);
            }
            _ if a.starts_with("--fields=") => {
                if !ctags_fields_supported(&a["--fields=".len()..]) && has_real() {
                    return ctags_fallback(fb_kind, raw_args, t0);
                }
            }
            _ if a.starts_with("--extras=") => {
                if !ctags_extras_supported(&a["--extras=".len()..]) && has_real() {
                    return ctags_fallback(fb_kind, raw_args, t0);
                }
            }
            _ if a.starts_with('-')
                && !a.starts_with("--")
                && a.len() > 2
                && a[1..]
                    .bytes()
                    .all(|b| matches!(b, b'R' | b'e' | b'x' | b'n' | b'N' | b'a' | b'u')) =>
            {
                for b in a[1..].bytes() {
                    match b {
                        b'R' => recursive = true,
                        b'e' => format = TagsFormat::Etags,
                        b'x' => format = TagsFormat::Xref,
                        b'n' => ex_line_nums = true,
                        b'N' => ex_line_nums = false,
                        b'a' => append = true,
                        b'u' => sort_tags = false,
                        _ => {}
                    }
                }
            }
            _ if a.starts_with('-') && a != "-" => return ctags_fallback(fb_kind, raw_args, t0),
            _ => paths.push(PathBuf::from(a)),
        }
        i += 1;
    }

    if !recursive {
        if paths.is_empty() {
            return ctags_fallback(fb_kind, raw_args, t0);
        }
        if paths.iter().any(|p| p != Path::new("-") && !p.exists()) {
            if has_real() {
                return ctags_fallback(fb_kind, raw_args, t0);
            }
            eprintln!("ctags (zmap): input file does not exist");
            return 1;
        }
        if paths.iter().any(|p| !p.is_dir() && Lang::from_path(p).is_none()) && has_real() {
            return ctags_fallback(fb_kind, raw_args, t0);
        }
    }

    let raw_dest = out_file.unwrap_or_else(|| match format {
        TagsFormat::Xref | TagsFormat::JsonLines => "-".to_string(),
        TagsFormat::Etags => "TAGS".to_string(),
        TagsFormat::ViTags => "tags".to_string(),
    });
    let target_dest =
        if matches!(raw_dest.as_str(), "/dev/stdout" | "/dev/fd/1" | "/proc/self/fd/1") {
            "-"
        } else {
            raw_dest.as_str()
        };

    let lang_mask = lang_filter.unwrap_or(u64::MAX);
    match emit_tags(
        recursive,
        &paths,
        format,
        ex_line_nums,
        sort_tags,
        append,
        lang_mask,
        target_dest,
    ) {
        Ok((rebuilt, pool_hits, emitted, est_raw)) => {
            maybe_record_shim_query(
                rebuilt,
                pool_hits,
                emitted,
                est_raw,
                t0.elapsed().as_micros() as u64,
                TelemetryKind::ShimCtags,
            );
            0
        }
        Err(e) => {
            let raw = e.to_string();
            let msg = sys::sanitize_tty_str(&raw, io::stderr().is_terminal());
            eprintln!("ctags (zmap): {msg}");
            if e.kind() == io::ErrorKind::PermissionDenied { 2 } else { 1 }
        }
    }
}

fn fallback_or_err(kind: ShimKind, raw_args: &[String]) -> i32 {
    match exec_fallback(kind, raw_args) {
        Ok(code) => code,
        Err(e) => {
            let raw = e.to_string();
            let msg = sys::sanitize_tty_str(&raw, io::stderr().is_terminal());
            eprintln!("zmap shim: {msg}");
            1
        }
    }
}

struct TagRow {
    name: String,
    path: String,
    line: u32,
    kind_ch: char,
    kind_word: &'static str,
    scope: String,
    scope_kind: &'static str,
    sig_line: String,
    byte_off: usize,
}

fn escape_tags_field(s: &str) -> String {
    if !s.bytes().any(|b| matches!(b, b'\t' | b'\r' | b'\n' | b'\\')) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

fn scope_field_name(kind: SymKind) -> &'static str {
    match kind {
        SymKind::Class => "class",
        SymKind::Struct => "struct",
        SymKind::Interface | SymKind::Trait => "interface",
        SymKind::Enum => "enum",
        SymKind::Module => "module",
        SymKind::Function | SymKind::Method | SymKind::Constructor => "function",
        _ => "scope",
    }
}

fn escape_vi_pattern(line: &str) -> String {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut out = String::with_capacity(trimmed.len() + 6);
    out.push_str("/^");
    let mut it = trimmed.chars().peekable();
    while let Some(ch) = it.next() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '/' => out.push_str("\\/"),
            '$' if it.peek().is_none() => out.push_str("\\$"),
            other => out.push(other),
        }
    }
    out.push_str("$/");
    out
}

#[inline]
fn extract_decl_line(src: &[u8], line_offs: &[u32], decl_line: u32) -> (String, usize) {
    if line_offs.is_empty() {
        return (String::new(), 0);
    }
    let li = (decl_line.max(1) as usize - 1).min(line_offs.len() - 1);
    let bo = line_offs[li] as usize;
    let le = line_offs.get(li + 1).map(|&o| (o as usize).saturating_sub(1)).unwrap_or(src.len());
    let sl = &src[bo.min(src.len())..le.min(src.len())];
    let sl = sl.strip_suffix(b"\r").unwrap_or(sl);
    (String::from_utf8_lossy(sl).into_owned(), bo)
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn push_tag_row(
    rows: &mut Vec<TagRow>,
    name: &str,
    path: &str,
    line: u32,
    kind: SymKind,
    flags: u8,
    lang: Lang,
    scope: &str,
    scope_kinds: &HashMap<&str, &'static str>,
    sig_line: String,
    byte_off: usize,
) {
    let (kind_word, kind_ch) = if (flags & SYM_FLAG_ENUM_VARIANT) != 0 {
        ("enumerator", 'e')
    } else {
        kind.ctags_kind(lang)
    };
    let scope_kind =
        if scope.is_empty() { "" } else { scope_kinds.get(scope).copied().unwrap_or("class") };
    rows.push(TagRow {
        name: name.to_string(),
        path: path.to_string(),
        line,
        kind_ch,
        kind_word,
        scope: scope.to_string(),
        scope_kind,
        sig_line,
        byte_off,
    });
}

fn collect_rows_from_file(
    abs_path: &Path,
    disp_path: &str,
    lang: Lang,
    scratch: &mut ScannerScratch,
    unit: &mut ParsedUnit,
    read_buf: &mut Vec<u8>,
    rows: &mut Vec<TagRow>,
) {
    if read_source_bounded_into(abs_path, MAX_SOURCE_FILE_BYTES, read_buf).is_err()
        || read_buf.is_empty()
    {
        return;
    }
    scan_source(read_buf, lang, disp_path, scratch, unit);
    let mut scope_kinds: HashMap<&str, &'static str> = HashMap::with_capacity(unit.syms.len());
    for p in &unit.syms {
        scope_kinds.entry(unit.str_at(p.name)).or_insert_with(|| scope_field_name(p.kind));
    }
    for s in &unit.syms {
        let (sig_line, byte_off) = extract_decl_line(read_buf, &scratch.line_offs, s.decl_line);
        push_tag_row(
            rows,
            unit.str_at(s.name),
            disp_path,
            s.decl_line,
            s.kind,
            s.flags,
            lang,
            unit.str_at(s.scope),
            &scope_kinds,
            sig_line,
            byte_off,
        );
    }
}

fn collect_rows_from_index(
    opened: &crate::index::OpenIndexResult,
    need_exact_source_lines: bool,
    lang_mask: u64,
    rows: &mut Vec<TagRow>,
) -> Result<(), crate::index::format::IndexCorruptError> {
    let idx = &opened.index;
    let all_files = idx.all_files()?;
    let mut read_buf = Vec::new();
    let mut line_offs = Vec::new();
    let root_handle = RootDirHandle::open(&opened.ws.root);
    let mut dir_cache = ParentDirFdCache::new();
    let tier = active_tier();

    for df in all_files {
        if (lang_mask & (1u64 << (df.lang & 63))) == 0 {
            continue;
        }
        let syms = idx.file_syms(df)?;
        if syms.is_empty() {
            continue;
        }
        let rel = idx.str_span(df.path)?;
        let lang = df.lang_enum();
        let has_lines = need_exact_source_lines
            && dir_cache
                .read_rel_with_hint(&root_handle, rel, None, MAX_SOURCE_FILE_BYTES, &mut read_buf)
                .is_ok()
            && !read_buf.is_empty()
            && {
                build_line_offsets(&read_buf, tier, &mut line_offs);
                !line_offs.is_empty()
            };

        let mut scope_kinds: HashMap<&str, &'static str> = HashMap::with_capacity(syms.len());
        for p in syms {
            scope_kinds
                .entry(idx.str_span(p.name)?)
                .or_insert_with(|| scope_field_name(p.sym_kind()));
        }

        for s in syms {
            let (sig_line, byte_off) = if has_lines {
                extract_decl_line(&read_buf, &line_offs, s.decl_line)
            } else if need_exact_source_lines {
                (idx.str_span(s.sig)?.to_string(), 0)
            } else {
                (String::new(), 0)
            };
            push_tag_row(
                rows,
                idx.str_span(s.name)?,
                rel,
                s.decl_line,
                s.sym_kind(),
                s.flags,
                lang,
                idx.str_span(s.scope)?,
                &scope_kinds,
                sig_line,
                byte_off,
            );
        }
    }
    Ok(())
}

fn write_direct_stream(dest: &Path, out_bytes: &[u8]) -> io::Result<()> {
    let mut f = fs::OpenOptions::new().write(true).open(dest)?;
    f.write_all(out_bytes)?;
    f.flush()
}

#[allow(clippy::too_many_arguments)]
fn emit_tags(
    recursive: bool,
    paths: &[PathBuf],
    format: TagsFormat,
    ex_line_nums: bool,
    sort_tags: bool,
    append: bool,
    lang_mask: u64,
    dest: &str,
) -> io::Result<(bool, usize, usize, usize)> {
    let mut rows: Vec<TagRow> = Vec::new();
    let mut rebuilt = false;
    let mut pool_hits = 0usize;
    let mut est_raw_bytes = 0usize;
    let need_exact_source_lines = (!ex_line_nums && format == TagsFormat::ViTags)
        || matches!(format, TagsFormat::Xref | TagsFormat::Etags);

    let cwd = std::env::current_dir()?;
    let cwd_is_root = crate::git::discover_workspace(&cwd)
        .map(|w| fs::canonicalize(&cwd).ok().as_ref() == Some(&w.root))
        .unwrap_or(false);

    if recursive
        && cwd_is_root
        && (paths.is_empty() || (paths.len() == 1 && paths[0] == Path::new(".")))
    {
        let opened = open_or_build_index(&cwd, false)?;
        rebuilt = opened.rebuilt;
        pool_hits = opened.build_stats.as_ref().map_or(0, |b| b.pool_hits);
        est_raw_bytes = (opened.index.file_count() as usize).saturating_mul(3200).min(98_304);
        if collect_rows_from_index(&opened, need_exact_source_lines, lang_mask, &mut rows).is_err()
        {
            rows.clear();
            let (ws, bad_tag) = (opened.ws, opened.index.trailer.file_id_tag);
            drop(opened.index);
            let fresh = rebuild_after_corruption(&ws, bad_tag)?;
            rebuilt = true;
            est_raw_bytes = (fresh.index.file_count() as usize).saturating_mul(3200).min(98_304);
            collect_rows_from_index(&fresh, need_exact_source_lines, lang_mask, &mut rows)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        }
    } else {
        let mut scratch = ScannerScratch::default();
        let mut unit = ParsedUnit::default();
        let mut read_buf = Vec::new();
        let default_dot = [PathBuf::from(".")];
        let targets: &[PathBuf] = if paths.is_empty() { &default_dot } else { paths };

        for p in targets {
            if p.is_dir() {
                if !recursive {
                    continue;
                }
                let sub_abs = fs::canonicalize(p).unwrap_or_else(|_| cwd.join(p));
                if sys::is_umbrella_dir(&sub_abs) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "refusing recursive tags scan on broad umbrella directory: {}",
                            sub_abs.display()
                        ),
                    ));
                }
                let sub_ws = crate::git::WorkspaceInfo {
                    root: sub_abs.clone(),
                    git_dir: None,
                    common_git_dir: None,
                    is_linked_worktree: false,
                };
                let p_str = normalize_shim_path(&p.to_string_lossy());
                let p_clean = p_str.strip_prefix("./").unwrap_or(&p_str).trim_end_matches('/');
                for df in crate::git::walk_workspace_files(&sub_ws)? {
                    if (lang_mask & (1u64 << ((df.lang as u8) & 63))) == 0 {
                        continue;
                    }
                    let abs = sub_abs.join(&df.rel_slash);
                    let disp = if p == Path::new(".") || p_clean.is_empty() {
                        df.rel_slash.clone()
                    } else {
                        format!("{p_clean}/{}", df.rel_slash)
                    };
                    collect_rows_from_file(
                        &abs,
                        &disp,
                        df.lang,
                        &mut scratch,
                        &mut unit,
                        &mut read_buf,
                        &mut rows,
                    );
                }
            } else if let Some(lang) = Lang::from_path(p)
                && (lang_mask & (1u64 << ((lang as u8) & 63))) != 0
            {
                let disp = normalize_shim_path(&p.to_string_lossy());
                let clean_disp = disp.strip_prefix("./").unwrap_or(&disp);
                collect_rows_from_file(
                    p,
                    clean_disp,
                    lang,
                    &mut scratch,
                    &mut unit,
                    &mut read_buf,
                    &mut rows,
                );
            }
        }
    }

    let mut out_bytes: Vec<u8> = Vec::with_capacity(rows.len() * 72 + 256);
    match format {
        TagsFormat::ViTags => {
            let mut merged_lines: Vec<String> = Vec::with_capacity(rows.len() + 64);
            let regenerated_paths: HashSet<String> =
                rows.iter().map(|r| escape_tags_field(&r.path)).collect();
            if append && dest != "-" && dest != "/dev/null" && Path::new(dest).exists() {
                let existing = read_source_bounded(Path::new(dest), 256 << 20)?;
                for raw_l in existing.split(|&b| b == b'\n') {
                    let raw_l = raw_l.strip_suffix(b"\r").unwrap_or(raw_l);
                    if raw_l.is_empty() || raw_l.starts_with(b"!") {
                        continue;
                    }
                    let line_s = String::from_utf8_lossy(raw_l);
                    let file_col = line_s.split('\t').nth(1).unwrap_or("");
                    if !regenerated_paths.contains(file_col) {
                        merged_lines.push(format!("{line_s}\n"));
                    }
                }
            }
            for r in &rows {
                let mut line_buf = String::with_capacity(160);
                let esc_name = escape_tags_field(&r.name);
                let esc_path = escape_tags_field(&r.path);
                if ex_line_nums {
                    let _ =
                        write!(line_buf, "{esc_name}\t{esc_path}\t{};\"\t{}", r.line, r.kind_ch);
                } else {
                    let pat = escape_vi_pattern(&r.sig_line);
                    let _ = write!(line_buf, "{esc_name}\t{esc_path}\t{pat};\"\t{}", r.kind_ch);
                }
                if !r.scope.is_empty() {
                    let sk = if r.scope_kind.is_empty() { "scope" } else { r.scope_kind };
                    let _ = write!(line_buf, "\t{sk}:{}", escape_tags_field(&r.scope));
                }
                line_buf.push('\n');
                merged_lines.push(line_buf);
            }
            if sort_tags {
                merged_lines.sort_unstable();
                merged_lines.dedup();
            }
            out_bytes
                .extend_from_slice(b"!_TAG_FILE_FORMAT\t2\t/extended format/\n!_TAG_FILE_SORTED\t");
            out_bytes.push(if sort_tags { b'1' } else { b'0' });
            out_bytes.extend_from_slice(
                b"\t/0=unsorted, 1=sorted, 2=foldcase/\n\
                  !_TAG_PROGRAM_NAME\tZenMap (ctags-compatible)\t//\n",
            );
            for l in &merged_lines {
                out_bytes.extend_from_slice(l.as_bytes());
            }
        }
        TagsFormat::Xref => {
            rows.sort_unstable_by(|a, b| {
                a.name
                    .cmp(&b.name)
                    .then_with(|| a.path.cmp(&b.path))
                    .then_with(|| a.line.cmp(&b.line))
            });
            let mut line_buf = String::with_capacity(160);
            for r in &rows {
                line_buf.clear();
                let _ = writeln!(
                    line_buf,
                    "{:<20} {:<12} {:>5} {:<24} {}",
                    r.name,
                    r.kind_word,
                    r.line,
                    r.path,
                    r.sig_line.trim()
                );
                out_bytes.extend_from_slice(line_buf.as_bytes());
            }
        }
        TagsFormat::JsonLines => {
            if sort_tags {
                rows.sort_unstable_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line.cmp(&b.line)));
            }
            let mut line_buf = String::with_capacity(192);
            for r in &rows {
                line_buf.clear();
                line_buf.push_str("{\"_type\":\"tag\",\"name\":\"");
                json_escape_into(&r.name, &mut line_buf);
                line_buf.push_str("\",\"path\":\"");
                json_escape_into(&r.path, &mut line_buf);
                let _ = write!(line_buf, "\",\"line\":{},\"kind\":\"{}\"", r.line, r.kind_word);
                if !r.scope.is_empty() {
                    let sk = if r.scope_kind.is_empty() { "scope" } else { r.scope_kind };
                    line_buf.push_str(",\"scope\":\"");
                    json_escape_into(&r.scope, &mut line_buf);
                    line_buf.push_str("\",\"scopeKind\":\"");
                    json_escape_into(sk, &mut line_buf);
                    line_buf.push('"');
                }
                line_buf.push_str("}\n");
                out_bytes.extend_from_slice(line_buf.as_bytes());
            }
        }
        TagsFormat::Etags => {
            let regenerated_paths: HashSet<&str> = rows.iter().map(|r| r.path.as_str()).collect();
            if append && dest != "-" && dest != "/dev/null" && Path::new(dest).exists() {
                let existing = read_source_bounded(Path::new(dest), 256 << 20)?;
                let mut pos = 0usize;
                while pos < existing.len() {
                    let Some(rel_ff) = existing[pos..].iter().position(|&b| b == 0x0c) else {
                        break;
                    };
                    let sec_start = pos + rel_ff;
                    let Some(hdr_body) = existing
                        .get(sec_start + 1..)
                        .and_then(|s| s.strip_prefix(b"\r\n").or_else(|| s.strip_prefix(b"\n")))
                    else {
                        break;
                    };
                    let Some(nl_pos) = hdr_body.iter().position(|&b| b == b'\n') else {
                        break;
                    };
                    let hdr_line =
                        hdr_body[..nl_pos].strip_suffix(b"\r").unwrap_or(&hdr_body[..nl_pos]);
                    let body_off = existing.len() - hdr_body.len() + nl_pos + 1;
                    if let Some(comma) = hdr_line.iter().rposition(|&b| b == b',')
                        && let Ok(byte_cnt) = std::str::from_utf8(&hdr_line[comma + 1..])
                            .unwrap_or("")
                            .parse::<usize>()
                    {
                        let sec_end = body_off.saturating_add(byte_cnt).min(existing.len());
                        let fpath = String::from_utf8_lossy(&hdr_line[..comma]);
                        if !regenerated_paths.contains(fpath.as_ref()) {
                            out_bytes.extend_from_slice(&existing[sec_start..sec_end]);
                        }
                        pos = sec_end;
                    } else {
                        pos = body_off;
                    }
                }
            }
            rows.sort_unstable_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line.cmp(&b.line)));
            let mut i = 0usize;
            let mut sec_buf = String::with_capacity(512);
            while i < rows.len() {
                let p = rows[i].path.as_str();
                sec_buf.clear();
                while i < rows.len() && rows[i].path == p {
                    let r = &rows[i];
                    let _ = writeln!(
                        sec_buf,
                        "{}\x7f{}\x01{},{}",
                        r.sig_line, r.name, r.line, r.byte_off
                    );
                    i += 1;
                }
                let _ = write!(sec_buf, ""); // keep capacity warm
                out_bytes.extend_from_slice(format!("\x0c\n{p},{}\n", sec_buf.len()).as_bytes());
                out_bytes.extend_from_slice(sec_buf.as_bytes());
            }
        }
    }

    if est_raw_bytes == 0 {
        est_raw_bytes = rows.len().saturating_mul(512).max(out_bytes.len());
    }
    let stats_tuple = (rebuilt, pool_hits, out_bytes.len(), est_raw_bytes);

    if dest == "-" {
        let stdout = io::stdout();
        let mut lock = BufWriter::new(stdout.lock());
        lock.write_all(&out_bytes)?;
        lock.flush()?;
    } else if dest == "/dev/null" || (cfg!(windows) && dest.eq_ignore_ascii_case("NUL")) {
        return Ok(stats_tuple);
    } else {
        let dest_path = Path::new(dest);
        if let Ok(sm) = fs::symlink_metadata(dest_path) {
            if sm.file_type().is_symlink() {
                return match fs::metadata(dest_path) {
                    Ok(t) if !t.is_file() && !t.is_dir() => {
                        write_direct_stream(dest_path, &out_bytes).map(|()| stats_tuple)
                    }
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing to clobber symlink tags output: {dest}"),
                    )),
                };
            }
            if !sm.is_file() {
                return write_direct_stream(dest_path, &out_bytes).map(|()| stats_tuple);
            }
        }
        let (mut tf, tmp) = sys::open_private_temp(dest_path, "tags")?;
        #[cfg(unix)]
        let _ = fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644));
        if let Err(e) = tf.write_all(&out_bytes).and_then(|()| tf.flush()) {
            drop(tf);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        drop(tf);
        if let Err(e) = sys::atomic_replace_file(&tmp, dest_path) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    Ok(stats_tuple)
}

// ==================== READTAGS SHIM ====================

fn write_readtags_line(
    out: &mut impl Write,
    line: &[u8],
    show_ext_fields: bool,
    line_nums: bool,
) -> usize {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if show_ext_fields {
        let _ = out.write_all(line);
        let _ = out.write_all(b"\n");
        return line.len() + 1;
    }
    let mut tabs = 0usize;
    let mut cut = line.len();
    for (i, &b) in line.iter().enumerate() {
        if b == b'\t' {
            tabs += 1;
            if tabs == 2 {
                let ex = &line[i + 1..];
                if let Some(delim) = ex.first().copied().filter(|&c| c == b'/' || c == b'?') {
                    let mut j = 1usize;
                    while j < ex.len() {
                        if ex[j] == b'\\' {
                            j = (j + 2).min(ex.len());
                            continue;
                        }
                        if ex[j] == delim {
                            j += 1;
                            break;
                        }
                        j += 1;
                    }
                    if ex.get(j..).is_some_and(|s| s.starts_with(b";\"")) {
                        cut = i + 1 + j;
                    }
                } else if let Some(semi_pos) = ex.windows(2).position(|w| w == b";\"") {
                    cut = i + 1 + semi_pos;
                }
                break;
            }
        }
    }
    let _ = out.write_all(&line[..cut]);
    let mut written = cut + 1;
    if line_nums && cut < line.len() {
        for field in line[cut..].split(|&b| b == b'\t') {
            if field.starts_with(b"line:") {
                let _ = out.write_all(b";\"\t");
                let _ = out.write_all(field);
                written += 3 + field.len();
                break;
            }
        }
    }
    let _ = out.write_all(b"\n");
    written
}

enum TagData {
    Mapped(memmap2::Mmap),
    Owned(Vec<u8>),
}

impl TagData {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Mapped(m) => m,
            Self::Owned(v) => v,
        }
    }
}

fn serve_readtags_from_index(
    queries: &[&str],
    list_all: bool,
    prefix_match: bool,
    icase: bool,
    show_ext: bool,
    line_nums: bool,
    t0: Instant,
) -> Option<i32> {
    let cwd = std::env::current_dir().ok()?;
    if sys::is_umbrella_dir(&cwd) {
        return None;
    }
    let cwd_canon = fs::canonicalize(&cwd).ok()?;
    let opened = open_or_build_index(&cwd, false).ok()?;
    if !cwd_canon.starts_with(&opened.ws.root) {
        return None;
    }
    let idx = &opened.index;
    if idx.file_count() == 0 {
        return None;
    }
    let mut matched_sids: Vec<u32> = Vec::new();
    if list_all {
        matched_sids.extend(0..idx.sym_count());
    } else if !prefix_match && !icase {
        for &q in queries {
            let _ = idx.lookup_syms_by_name(q, &mut matched_sids);
        }
    } else {
        for sid in 0..idx.sym_count() {
            let Ok(s) = idx.sym(sid) else { continue };
            let Ok(nm) = idx.str_span(s.name) else { continue };
            let hit = queries.iter().any(|&q| match (icase, prefix_match) {
                (true, true) => {
                    nm.len() >= q.len()
                        && nm.as_bytes()[..q.len()].eq_ignore_ascii_case(q.as_bytes())
                }
                (true, false) => nm.eq_ignore_ascii_case(q),
                (false, true) => nm.starts_with(q),
                (false, false) => nm == q,
            });
            if hit {
                matched_sids.push(sid);
            }
        }
    }

    let root_handle = RootDirHandle::open(&opened.ws.root);
    let mut dir_cache = ParentDirFdCache::new();
    let mut read_buf = Vec::new();
    let mut line_offs = Vec::new();
    let mut loaded_fid: Option<(u32, bool)> = None;
    let tier = active_tier();

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut emitted_bytes = 0usize;
    let mut line_buf = String::with_capacity(192);
    for sid in matched_sids {
        let Ok(s) = idx.sym(sid) else { continue };
        let Ok(df) = idx.file(s.file_id) else { continue };
        let Ok(rel_ws) = idx.str_span(df.path) else { continue };
        let abs_f = opened.ws.root.join(rel_ws);
        if !abs_f.starts_with(&cwd_canon) {
            continue;
        }
        let disp_path = abs_f
            .strip_prefix(&cwd_canon)
            .map(|r| normalize_shim_path(&r.to_string_lossy()))
            .unwrap_or_else(|_| rel_ws.replace('\\', "/"));
        let Ok(nm) = idx.str_span(s.name) else { continue };
        let Ok(sig) = idx.str_span(s.sig) else { continue };
        let Ok(scope) = idx.str_span(s.scope) else { continue };
        let (_, kind_ch) = s.sym_kind().ctags_kind(df.lang_enum());
        line_buf.clear();
        line_buf.push_str(&escape_tags_field(nm));
        line_buf.push('\t');
        line_buf.push_str(&escape_tags_field(&disp_path));
        line_buf.push('\t');
        if line_nums {
            let _ = write!(line_buf, "{}", s.decl_line);
        } else {
            let has_src = if let Some((fid, ok)) = loaded_fid
                && fid == s.file_id
            {
                ok
            } else {
                let ok = dir_cache
                    .read_rel_with_hint(
                        &root_handle,
                        rel_ws,
                        None,
                        MAX_SOURCE_FILE_BYTES,
                        &mut read_buf,
                    )
                    .is_ok()
                    && !read_buf.is_empty()
                    && {
                        build_line_offsets(&read_buf, tier, &mut line_offs);
                        !line_offs.is_empty()
                    };
                loaded_fid = Some((s.file_id, ok));
                ok
            };
            if has_src {
                let (decl_ln, _) = extract_decl_line(&read_buf, &line_offs, s.decl_line);
                let pat_src = if decl_ln.is_empty() { sig } else { decl_ln.as_str() };
                line_buf.push_str(&escape_vi_pattern(pat_src));
            } else {
                line_buf.push_str(&escape_vi_pattern(sig));
            }
        }
        if show_ext {
            let _ = write!(line_buf, ";\"\tkind:{kind_ch}\tline:{}", s.decl_line);
            if !scope.is_empty() {
                let _ = write!(line_buf, "\tscope:{}", escape_tags_field(scope));
            }
        }
        line_buf.push('\n');
        let _ = out.write_all(line_buf.as_bytes());
        emitted_bytes += line_buf.len();
    }
    let _ = out.flush();
    let pool_hits = opened.build_stats.as_ref().map_or(0, |b| b.pool_hits);
    let est_raw = (idx.file_count() as usize).saturating_mul(3200).min(32_768);
    maybe_record_shim_query(
        opened.rebuilt,
        pool_hits,
        emitted_bytes,
        est_raw,
        t0.elapsed().as_micros() as u64,
        TelemetryKind::ShimReadtags,
    );
    Some(0)
}

fn run_readtags(raw_args: &[String]) -> i32 {
    let t0 = Instant::now();
    let mut tag_file = PathBuf::from("tags");
    let mut explicit_tag_file = false;
    let mut prefix_match = false;
    let mut icase = false;
    let mut list_all = false;
    let mut show_ext = false;
    let mut line_nums = false;
    let mut end_of_opts = false;
    let mut queries: Vec<&str> = Vec::new();

    let mut i = 0usize;
    while i < raw_args.len() {
        let a = raw_args[i].as_str();
        if end_of_opts {
            queries.push(a);
            i += 1;
            continue;
        }
        match a {
            "-t" | "--tag-file" => {
                i += 1;
                let Some(tf) = raw_args.get(i) else {
                    return exec_fallback(ShimKind::Readtags, raw_args).unwrap_or(1);
                };
                tag_file = PathBuf::from(tf);
                explicit_tag_file = true;
            }
            "-p" | "--prefix-match" => prefix_match = true,
            "-i" | "--icase-match" => icase = true,
            "-l" | "--list" => list_all = true,
            "-e" | "--extension-fields" => show_ext = true,
            "-n" | "--line-number" => line_nums = true,
            "-" | "--" => end_of_opts = true,
            _ if a.starts_with('-') => {
                return exec_fallback(ShimKind::Readtags, raw_args).unwrap_or(1);
            }
            _ => queries.push(a),
        }
        i += 1;
    }

    if !list_all && queries.is_empty() {
        return exec_fallback(ShimKind::Readtags, raw_args).unwrap_or(1);
    }

    let tag_storage: TagData = if tag_file == Path::new("-") {
        let mut buf = Vec::new();
        if io::stdin().take(256 << 20).read_to_end(&mut buf).is_err() {
            return 1;
        }
        TagData::Owned(buf)
    } else if let Ok(f) = sys::open_nosym_ro(&tag_file) {
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if len > 0
            && len <= (256 << 20)
            && let Ok(mm) = unsafe { memmap2::Mmap::map(&f) }
        {
            TagData::Mapped(mm)
        } else {
            drop(f);
            match read_source_bounded(&tag_file, 256 << 20) {
                Ok(b) => TagData::Owned(b),
                Err(_) => return 1,
            }
        }
    } else {
        if !explicit_tag_file
            && !tag_file.exists()
            && let Some(rc) = serve_readtags_from_index(
                &queries,
                list_all,
                prefix_match,
                icase,
                show_ext,
                line_nums,
                t0,
            )
        {
            return rc;
        }
        let raw = tag_file.display().to_string();
        let disp = sys::sanitize_tty_str(&raw, io::stderr().is_terminal());
        eprintln!("readtags: cannot open tag file '{disp}' : No such file");
        return 1;
    };
    let data = tag_storage.as_slice();
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut emitted_bytes = 0usize;

    if list_all {
        for line in data.split(|&b| b == b'\n') {
            if !line.is_empty() && !line.starts_with(b"!") {
                emitted_bytes += write_readtags_line(&mut out, line, show_ext, line_nums);
            }
        }
        let _ = out.flush();
        maybe_record_shim_query(
            false,
            0,
            emitted_bytes,
            data.len().min(65_536),
            t0.elapsed().as_micros() as u64,
            TelemetryKind::ShimReadtags,
        );
        return 0;
    }

    let is_sorted_1 = data[..8192.min(data.len())]
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .any(|l| l == b"!_TAG_FILE_SORTED\t1" || l.starts_with(b"!_TAG_FILE_SORTED\t1\t"));

    for &q in &queries {
        let q_bytes = q.as_bytes();
        if !icase && is_sorted_1 && !q_bytes.is_empty() {
            let (mut lo, mut hi) = (0usize, data.len());
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let mut ls = mid;
                while ls > 0 && data[ls - 1] != b'\n' {
                    ls -= 1;
                }
                let nl = data[ls..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|p| ls + p)
                    .unwrap_or(data.len());
                if data[ls] == b'!' {
                    lo = (nl + 1).min(data.len());
                    continue;
                }
                let line_slice = &data[ls..nl];
                let tab = line_slice.iter().position(|&b| b == b'\t').unwrap_or(line_slice.len());
                if &line_slice[..tab] < q_bytes {
                    lo = (nl + 1).min(data.len());
                } else {
                    hi = ls;
                }
            }
            let mut pos = lo;
            while pos < data.len() {
                let nl = data[pos..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|p| pos + p)
                    .unwrap_or(data.len());
                let line = &data[pos..nl];
                if !line.is_empty() && !line.starts_with(b"!") {
                    let tab = line.iter().position(|&b| b == b'\t').unwrap_or(line.len());
                    let name = &line[..tab];
                    let matched =
                        if prefix_match { name.starts_with(q_bytes) } else { name == q_bytes };
                    if matched {
                        emitted_bytes += write_readtags_line(&mut out, line, show_ext, line_nums);
                    } else if name > q_bytes && (!prefix_match || !name.starts_with(q_bytes)) {
                        break;
                    }
                }
                pos = (nl + 1).min(data.len());
            }
            continue;
        }

        for line in data.split(|&b| b == b'\n') {
            if line.is_empty() || line.starts_with(b"!") {
                continue;
            }
            let tab = line.iter().position(|&b| b == b'\t').unwrap_or(line.len());
            let name = &line[..tab];
            let matched = match (icase, prefix_match) {
                (true, true) => {
                    name.len() >= q_bytes.len()
                        && name[..q_bytes.len()].eq_ignore_ascii_case(q_bytes)
                }
                (true, false) => name.eq_ignore_ascii_case(q_bytes),
                (false, true) => name.starts_with(q_bytes),
                (false, false) => name == q_bytes,
            };
            if matched {
                emitted_bytes += write_readtags_line(&mut out, line, show_ext, line_nums);
            }
        }
    }
    let _ = out.flush();
    maybe_record_shim_query(
        false,
        0,
        emitted_bytes,
        data.len().min(32_768),
        t0.elapsed().as_micros() as u64,
        TelemetryKind::ShimReadtags,
    );
    0
}

// ==================== AST-GREP ACCELERATOR SHIM ====================

const AST_KEYWORDS: &[&str] = &[
    "abstract",
    "async",
    "await",
    "boolean",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "contract",
    "create",
    "default",
    "delete",
    "elif",
    "else",
    "enum",
    "event",
    "export",
    "extends",
    "false",
    "final",
    "finally",
    "from",
    "func",
    "function",
    "global",
    "impl",
    "implements",
    "import",
    "index",
    "interface",
    "internal",
    "isize",
    "library",
    "match",
    "module",
    "mut",
    "namespace",
    "null",
    "number",
    "object",
    "override",
    "package",
    "payable",
    "private",
    "protected",
    "public",
    "readonly",
    "record",
    "return",
    "returns",
    "select",
    "self",
    "static",
    "string",
    "struct",
    "super",
    "switch",
    "table",
    "then",
    "this",
    "throw",
    "throws",
    "trait",
    "true",
    "type",
    "typeof",
    "undefined",
    "unsafe",
    "usize",
    "view",
    "virtual",
    "void",
    "where",
    "while",
    "with",
    "yield",
];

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
                    if AST_KEYWORDS.iter().any(|&kw| kw.eq_ignore_ascii_case(tok)) {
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

fn extract_single_scan_rule_pattern(yaml: &str) -> Option<(String, String)> {
    let mut body = yaml.trim_start();
    if let Some(rest) = body.strip_prefix("---")
        && (rest.starts_with('\n') || rest.starts_with("\r\n"))
    {
        body = rest.trim_start_matches(['\r', '\n']);
    }
    let lines: Vec<&str> = body.lines().collect();
    for (li, &ln) in lines.iter().enumerate() {
        let t = ln.trim();
        if t.starts_with("---") {
            return None;
        }
        if t == "..." {
            if lines[li + 1..].iter().any(|r| !r.trim().is_empty() && !r.trim().starts_with('#')) {
                return None;
            }
            break;
        }
    }
    let mut lang_out: Option<String> = None;
    let mut pat_out: Option<String> = None;
    let mut in_pattern_obj = false;
    let mut pattern_obj_indent = 0usize;
    let mut idx = 0usize;
    while idx < lines.len() {
        let ln = lines[idx];
        let trimmed = ln.trim();
        if trimmed == "..." {
            break;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        let indent = ln.len() - ln.trim_start().len();
        if in_pattern_obj && indent <= pattern_obj_indent {
            in_pattern_obj = false;
        }
        let (k_raw, v_raw) = trimmed.split_once(':')?;
        if v_raw.trim_start().starts_with('{') || v_raw.trim_start().starts_with('[') {
            return None;
        }
        let key = k_raw.trim_start_matches("- ").trim();
        if key.starts_with('"') || key.starts_with('\'') {
            return None;
        }
        if matches!(
            key,
            "fix"
                | "rewriters"
                | "any"
                | "not"
                | "matches"
                | "files"
                | "ignores"
                | "transform"
                | "utils"
                | "constraints"
                | "stopBy"
                | "selector"
        ) {
            return None;
        }
        let read_block_scalar =
            |parent_indent: usize, start_li: usize, folded: bool| -> (String, usize) {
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
                    if bi <= parent_indent {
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
        let vt = v_raw.trim();
        if key == "language" {
            if lang_out.is_some() {
                return None;
            }
            lang_out = Some(unquote_yaml_scalar(v_raw)?);
        } else if key == "pattern" {
            if matches!(vt, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                let (blk, next_j) = read_block_scalar(indent, idx + 1, vt.starts_with('>'));
                if pat_out.is_none() && !blk.is_empty() {
                    pat_out = Some(blk);
                }
                idx = next_j;
                continue;
            } else if vt.is_empty() {
                in_pattern_obj = true;
                pattern_obj_indent = indent;
            } else if pat_out.is_none() {
                pat_out = Some(unquote_yaml_scalar(v_raw)?);
            }
        } else if in_pattern_obj && key == "context" {
            if matches!(vt, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                let (blk, next_j) = read_block_scalar(indent, idx + 1, vt.starts_with('>'));
                if pat_out.is_none() && !blk.is_empty() {
                    pat_out = Some(blk);
                }
                idx = next_j;
                continue;
            } else if pat_out.is_none() {
                pat_out = Some(unquote_yaml_scalar(v_raw)?);
            }
        }
        idx += 1;
    }
    lang_out.zip(pat_out)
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

fn run_ast_grep(raw_args: &[String]) -> i32 {
    let t0 = Instant::now();
    if raw_args.is_empty() {
        return fallback_or_err(ShimKind::AstGrep, raw_args);
    }

    let mut idx = 0usize;
    let mut is_scan_mode = false;
    let mut forwarded: Vec<String> = Vec::with_capacity(raw_args.len() + 4);
    let mut pattern: Option<String> = None;
    let mut lang: Option<String> = None;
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
                | "--filter" | "--follow" | "--no-ignore" | "--globs" | "--inspect" => {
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
                    || a.starts_with("--inspect=") =>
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
                            TelemetryKind::ShimAstGrepFbSubcmd,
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
                            TelemetryKind::ShimAstGrepFbSubcmd,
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
                            TelemetryKind::ShimAstGrepFbSubcmd,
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
                            TelemetryKind::ShimAstGrepFbSubcmd,
                        );
                        return rc;
                    }
                    rule_src = Some(ScanRuleSrc::File(a["--rule=".len()..].to_string()));
                    forwarded.push(a.to_string());
                }
                "--json" => {
                    if let Some(next) = raw_args.get(si + 1).map(String::as_str)
                        && matches!(next, "pretty" | "stream" | "compact")
                    {
                        si += 1;
                        json_style = Some(next.to_string());
                        forwarded.push(a.to_string());
                        forwarded.push(next.to_string());
                    } else {
                        json_style = Some("pretty".to_string());
                        forwarded.push(a.to_string());
                    }
                }
                _ if a.starts_with("--json=") => {
                    json_style = Some(a["--json=".len()..].to_string());
                    forwarded.push(a.to_string());
                }
                "--include-metadata" => forwarded.push(a.to_string()),
                "--format" | "--report-style" | "--color" | "-j" | "--threads" => {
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
                    || a.starts_with("--threads=") =>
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
        let yaml_opt = match rule_src {
            Some(ScanRuleSrc::Inline(y)) => Some(y),
            Some(ScanRuleSrc::File(p)) => read_source_bounded(Path::new(&p), 65_536)
                .ok()
                .and_then(|b| String::from_utf8(b).ok()),
            None => None,
        };
        let Some((rule_lang, rule_pat)) =
            yaml_opt.as_deref().and_then(extract_single_scan_rule_pattern)
        else {
            let rc = fallback_or_err(ShimKind::AstGrep, raw_args);
            maybe_record_shim_query(
                false,
                0,
                512,
                512,
                t0.elapsed().as_micros() as u64,
                TelemetryKind::ShimAstGrepFbSubcmd,
            );
            return rc;
        };
        lang = Some(rule_lang);
        pattern = Some(rule_pat);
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
                if let Some(next) = raw_args.get(idx + 1).map(String::as_str)
                    && matches!(next, "pretty" | "stream" | "compact")
                {
                    idx += 1;
                    json_style = Some(next.to_string());
                    forwarded.push(a.to_string());
                    forwarded.push(next.to_string());
                } else {
                    json_style = Some("pretty".to_string());
                    forwarded.push(a.to_string());
                }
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

    let Some(pat) = pattern else {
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
    };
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
        && matches!(l.to_ascii_lowercase().as_str(), "md" | "markdown" | "mdx" | "html")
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
    if lang.is_none() && pat.contains('$') {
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
    let is_sql = lang.as_deref().is_some_and(|l| {
        matches!(
            l.to_ascii_lowercase().as_str(),
            "sql" | "postgres" | "postgresql" | "sqlite" | "mysql"
        )
    });

    let warm_zmi_exists = crate::git::discover_workspace(&index_base)
        .ok()
        .and_then(|ws| crate::index::cache_paths_for_in(&ws, None).ok())
        .is_some_and(|cp| cp.index_path.is_file());

    // Tier 1A: Sub-0.2ms in-process ZMAPIDX1 declaration lookup when a warm `.zmi` already exists,
    // OR standalone build+lookup (~1-4 ms) when `zrg` is not installed.
    let allow_idx_tier = zrg_bin.is_none() || warm_zmi_exists;
    if allow_idx_tier
        && let Some(ref l) = lang
        && let Some((langs, decl_id)) = decl_ident_from_pattern(l, &pat)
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

    // Tier 1B / 3: Zero-fork in-process SIMD literal anchor pre-filter across ZMAPIDX1-indexed files!
    // Runs BEFORE spawning an external `zrg`/`rg` process whenever a warm `.zmi` already exists on a
    // `<= 512`-file workspace, OR up to `8,192` files when neither `zrg` nor `rg` is installed.
    let has_anchor = extract_ast_anchor(&pat, lang.as_deref());
    let file_cap_for_inproc: u32 = if grep_bin.is_none() { 8192 } else { 512 };
    if narrowed.is_none()
        && !over_cap
        && (warm_zmi_exists || grep_bin.is_none())
        && let (Some(l), Some(anchor)) = (lang.as_deref(), has_anchor)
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
                let anchor_b = anchor.as_bytes();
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
                    let hit = if is_sql {
                        contains_ascii_icase(&read_buf, anchor_b)
                    } else {
                        sys::contains_subslice(&read_buf, anchor_b)
                    };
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
        && let Some(anchor) = has_anchor
        && let Some(ref bin) = grep_bin
    {
        let mut cmd = Command::new(bin);
        cmd.args(["--no-config", "--color=never", "--no-messages", "-l", "-F"]);
        if is_sql {
            cmd.arg("-i");
        }
        cmd.args(["-e", anchor, "--"]);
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
            } else if has_anchor.is_none() {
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
