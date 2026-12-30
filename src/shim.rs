//! Drop-in `ctags`, `etags`, and `readtags` compatibility shim backed by `zmap`'s SIMD scanner
//! and authenticated `ZMAPIDX1` workspace index, with zero-byte-emitted fallback to Universal Ctags.

use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    fs,
    io::{self, BufWriter, IsTerminal, Read as _, Write},
    path::{Path, PathBuf},
};

use crate::{
    index::{open_or_build_index, rebuild_after_corruption},
    model::{Lang, ParsedUnit, SymKind},
    scan::{ScannerScratch, scan_source},
    simd::{active_tier, build_line_offsets},
    sys::{
        self, MAX_SOURCE_FILE_BYTES, ParentDirFdCache, RootDirHandle, json_escape_into,
        read_source_bounded, read_source_bounded_into,
    },
    wrapper::{ShimKind, exec_fallback, find_real_tool, is_bypass_enabled},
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
    match kind {
        ShimKind::Ctags => run_ctags_or_etags(false, raw_args),
        ShimKind::Etags => run_ctags_or_etags(true, raw_args),
        ShimKind::Readtags => run_readtags(raw_args),
    }
}

fn run_ctags_or_etags(default_etags: bool, raw_args: &[String]) -> i32 {
    let fb_kind = if default_etags { ShimKind::Etags } else { ShimKind::Ctags };
    let mut cached_real: Option<bool> = None;
    let mut has_real = || *cached_real.get_or_insert_with(|| find_real_tool(fb_kind).is_some());

    let mut format = if default_etags { TagsFormat::Etags } else { TagsFormat::ViTags };
    let mut recursive = false;
    let mut ex_line_nums = default_etags;
    let mut out_file: Option<String> = None;
    let mut append = false;
    let mut sort_tags = true;
    let mut paths: Vec<PathBuf> = Vec::new();

    let mut i = 0usize;
    while i < raw_args.len() {
        let a = raw_args[i].as_str();
        match a {
            "-R" | "--recurse" | "--recurse=yes" => recursive = true,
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
                    return fallback_or_err(fb_kind, raw_args);
                };
                out_file = Some(v.clone());
            }
            _ if a.starts_with("-f") && a.len() > 2 => out_file = Some(a[2..].to_string()),
            "--sort=yes" => sort_tags = true,
            "--sort=no" | "-u" => sort_tags = false,
            "--totals" | "--totals=yes" | "--totals=no" => {}
            _ if (a.starts_with("--fields=")
                || a.starts_with("--extras=")
                || a.starts_with("--languages="))
                && has_real() =>
            {
                return fallback_or_err(fb_kind, raw_args);
            }
            _ if a.starts_with("--fields=")
                || a.starts_with("--extras=")
                || a.starts_with("--languages=") => {}
            _ if a.starts_with('-') && a != "-" => return fallback_or_err(fb_kind, raw_args),
            _ => paths.push(PathBuf::from(a)),
        }
        i += 1;
    }

    if !recursive {
        if paths.is_empty() {
            return fallback_or_err(fb_kind, raw_args);
        }
        if paths.iter().any(|p| !p.is_dir() && Lang::from_path(p).is_none()) && has_real() {
            return fallback_or_err(fb_kind, raw_args);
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

    if let Err(e) =
        emit_tags(recursive, &paths, format, ex_line_nums, sort_tags, append, target_dest)
    {
        let raw = e.to_string();
        let msg = sys::sanitize_tty_str(&raw, io::stderr().is_terminal());
        eprintln!("ctags (zmap): {msg}");
        return if e.kind() == io::ErrorKind::PermissionDenied { 2 } else { 1 };
    }
    0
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
    lang: Lang,
    scope: &str,
    scope_kinds: &HashMap<&str, &'static str>,
    sig_line: String,
    byte_off: usize,
) {
    let (kind_word, kind_ch) = kind.ctags_kind(lang);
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

fn emit_tags(
    recursive: bool,
    paths: &[PathBuf],
    format: TagsFormat,
    ex_line_nums: bool,
    sort_tags: bool,
    append: bool,
    dest: &str,
) -> io::Result<()> {
    let mut rows: Vec<TagRow> = Vec::new();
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
        if collect_rows_from_index(&opened, need_exact_source_lines, &mut rows).is_err() {
            rows.clear();
            let (ws, bad_tag) = (opened.ws, opened.index.trailer.file_id_tag);
            drop(opened.index);
            let fresh = rebuild_after_corruption(&ws, bad_tag)?;
            collect_rows_from_index(&fresh, need_exact_source_lines, &mut rows)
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
                let p_str = p.to_string_lossy();
                let p_clean = p_str.strip_prefix("./").unwrap_or(&p_str).trim_end_matches('/');
                for df in crate::git::walk_workspace_files(&sub_ws)? {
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
            } else if let Some(lang) = Lang::from_path(p) {
                let disp = p.to_string_lossy();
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

    if dest == "-" {
        let stdout = io::stdout();
        let mut lock = BufWriter::new(stdout.lock());
        lock.write_all(&out_bytes)?;
        lock.flush()?;
    } else if dest == "/dev/null" || (cfg!(windows) && dest.eq_ignore_ascii_case("NUL")) {
        return Ok(());
    } else {
        let dest_path = Path::new(dest);
        if let Ok(sm) = fs::symlink_metadata(dest_path) {
            if sm.file_type().is_symlink() {
                return match fs::metadata(dest_path) {
                    Ok(t) if !t.is_file() && !t.is_dir() => {
                        write_direct_stream(dest_path, &out_bytes)
                    }
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing to clobber symlink tags output: {dest}"),
                    )),
                };
            }
            if !sm.is_file() {
                return write_direct_stream(dest_path, &out_bytes);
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
    Ok(())
}

// ==================== READTAGS SHIM ====================

fn write_readtags_line(out: &mut impl Write, line: &[u8], show_ext_fields: bool) {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if show_ext_fields {
        let _ = out.write_all(line);
        let _ = out.write_all(b"\n");
        return;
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
    let _ = out.write_all(b"\n");
}

fn run_readtags(raw_args: &[String]) -> i32 {
    let mut tag_file = PathBuf::from("tags");
    let mut prefix_match = false;
    let mut icase = false;
    let mut list_all = false;
    let mut show_ext = false;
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
            }
            "-p" | "--prefix-match" => prefix_match = true,
            "-i" | "--icase-match" => icase = true,
            "-l" | "--list" => list_all = true,
            "-e" | "--extension-fields" => show_ext = true,
            "-n" | "--line-number" => {}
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

    let data: Vec<u8> = if tag_file == Path::new("-") {
        let mut buf = Vec::new();
        if io::stdin().take(256 << 20).read_to_end(&mut buf).is_err() {
            return 1;
        }
        buf
    } else {
        match read_source_bounded(&tag_file, 256 << 20) {
            Ok(b) => b,
            Err(_) => {
                let raw = tag_file.display().to_string();
                let disp = sys::sanitize_tty_str(&raw, io::stderr().is_terminal());
                eprintln!("readtags: cannot open tag file '{disp}' : No such file");
                return 1;
            }
        }
    };
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    if list_all {
        for line in data.split(|&b| b == b'\n') {
            if !line.is_empty() && !line.starts_with(b"!") {
                write_readtags_line(&mut out, line, show_ext);
            }
        }
        let _ = out.flush();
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
                        write_readtags_line(&mut out, line, show_ext);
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
                write_readtags_line(&mut out, line, show_ext);
            }
        }
    }
    let _ = out.flush();
    0
}
