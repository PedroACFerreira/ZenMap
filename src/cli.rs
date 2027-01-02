//! Hand-rolled zero-dependency CLI parser and dispatcher for `zmap` + `ctags`/`etags`/`readtags` shims.

use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{
    index::{
        OpenIndexResult, format::IndexCorruptError, open_or_build_index, prune_cache_dir,
        rebuild_after_corruption,
    },
    query::{
        ImpactOpts, OutlineExtra, OutlineOpts, OutlinePlan, RefsOpts, has_glob_meta,
        looks_like_file_path, parse_kind_mask, parse_lang_mask_strict, parse_slice_spec,
        resolve_outline_plan, run_def_filtered_budget, run_files, run_impact_in_dir_budget,
        run_outline_with_plan, run_refs_with_site_filter_budget_ws,
        run_slice_in_dir_budget_with_miss, try_find_enclosing_field_def,
    },
    self_update::{maybe_spawn_background_autoupdate, run_autoupdate_cli, run_update_cli},
    shim::run_shim,
    stats::{
        CliErrCategory, TelemetryKind, clear_stats, format_ledger_json, load_ledger,
        maybe_record_cli_error_detail, maybe_record_query_with_cause, set_telemetry,
    },
    sys,
    tools::{run_audit_agents, run_bench, run_doctor, run_unwire_agents, run_verify},
    wrapper::ShimKind,
};

const HELP_TEXT: &str = "\
zmap — Sub-5ms structural codebase map, call-graph refs, blast-radius impact & ctags shim

USAGE:
  zmap outline [path...] [--depth N] [--exported] [--budget <tokens>] [-k <kind>] [-l <lang>] [-n N] [--json]
  zmap def <symbol>... [--scope <Type>] [-f <file>] [-k <kind>] [-l <lang>] [-i] [-n N] [--budget <tokens>] [--no-tests] [--json]
  zmap refs <symbol>... [--scope <Type>] [--callers] [--impls] [--no-tests] [-l <lang>] [-n N] [--budget <tokens>] [--json]
  zmap impact [<symbol_or_file>] [--git-diff] [--depth N] [--budget <tokens>] [--json]
  zmap slice <file:symbol_or_line>... [-C N] [--scope <Type>] [-f <file>] [-L <start-end>] [--budget <tokens>] [--json]
  zmap files [path...] [-l <lang>] [--no-tests] [-i] [-n N] [--budget <tokens>] [--json]

MANAGEMENT & DIAGNOSTICS:
  zmap --update [--check] [--force]      Self-update from GitHub Releases (SHA-256 verified)
  zmap --auto-update [on|off|status]     Configure 24h non-blocking background auto-update (default: on)
  zmap --doctor [--json]                 Verify SIMD tier, private cache, auto-update & agent wiring
  zmap --verify [-C <dir>] [--json]      Verify every 4-KiB NH-SipHash MAC page of workspace index
  zmap --bench  [-C <dir>] [--json]      Run interleaved cold-build + warm-query self-benchmark
  zmap --audit-agents [--fix] [--shims]  Inspect or install coding-agent skills & tool wrappers
  zmap --unwire-agents                   Cleanly remove all ZenMap skills, rules & tool wrappers
  zmap --cache status|prune|clear        Inspect or prune ~/.cache/zmap/v1 (14d TTL, 512 MiB cap)
  zmap --telemetry on|off|status         Manage opt-in redacted local-only token-savings counters
  zmap --stats [--clear-stats]           Show or reset local query & token-savings ledger

GLOBAL OPTIONS:
  -C, --cwd <dir>     Run as if started in <dir>
      --rebuild       Force fresh workspace index build
      --json          Emit machine-readable JSON
  -h, --help          Print help
  -V, --version       Print version
";

fn write_stdout(s: &str) -> i32 {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    match handle.write_all(s.as_bytes()).and_then(|_| handle.flush()) {
        Ok(()) => 0,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(_) => 1,
    }
}

fn map_io_err(e: &io::Error) -> i32 {
    let raw = e.to_string();
    let msg = sys::sanitize_tty_str(&raw, io::stderr().is_terminal());
    eprintln!("zmap: {msg}");
    if e.kind() == io::ErrorKind::PermissionDenied { 2 } else { 1 }
}

fn execute_with_recovery<F>(
    target_dir: &Path,
    force_rebuild: bool,
    mut op: F,
) -> io::Result<(OpenIndexResult, String, bool)>
where
    F: FnMut(
        &crate::git::WorkspaceInfo,
        &crate::index::format::MappedIndex,
    ) -> Result<(String, bool), IndexCorruptError>,
{
    let opened = open_or_build_index(target_dir, force_rebuild)?;
    match op(&opened.ws, &opened.index) {
        Ok((out, ok)) => Ok((opened, out, ok)),
        Err(_corrupt) => {
            let (ws, bad_tag) = (opened.ws, opened.index.trailer.file_id_tag);
            drop(opened.index);
            let fresh = rebuild_after_corruption(&ws, bad_tag)?;
            let (out, ok) = op(&fresh.ws, &fresh.index).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("index corrupt after rebuild: {e:?}"),
                )
            })?;
            Ok((fresh, out, ok))
        }
    }
}

#[derive(Clone, Copy)]
enum DirectCmd {
    Outline,
    Files,
    Def { qualified: bool },
    Refs { qualified: bool, sym_known: bool },
    Impact,
    Slice { miss: Option<crate::stats::SliceMissKind> },
}

fn finish_query(
    res: io::Result<(OpenIndexResult, String, bool)>,
    est_raw_bytes: usize,
    always_zero_exit: bool,
    t0: Instant,
    cmd: DirectCmd,
) -> i32 {
    match res {
        Ok((opened, out, found)) => {
            let pool_h = opened.build_stats.as_ref().map_or(0, |b| b.pool_hits);
            let tkind = match cmd {
                DirectCmd::Outline => TelemetryKind::Outline,
                DirectCmd::Files => TelemetryKind::Files,
                DirectCmd::Def { qualified } => TelemetryKind::Def { found, qualified },
                DirectCmd::Refs { qualified, sym_known } => {
                    TelemetryKind::Refs { found: found || sym_known, qualified }
                }
                DirectCmd::Impact => TelemetryKind::Impact { found },
                DirectCmd::Slice { miss } => TelemetryKind::Slice { found, miss },
            };
            maybe_record_query_with_cause(
                &opened.cache_dir,
                opened.rebuilt,
                opened.rebuild_cause,
                pool_h,
                out.len(),
                est_raw_bytes,
                t0.elapsed().as_micros() as u64,
                tkind,
            );
            let rc = if !out.is_empty() { write_stdout(&out) } else { 0 };
            if rc != 0 {
                rc
            } else if always_zero_exit || found {
                0
            } else {
                1
            }
        }
        Err(e) => map_io_err(&e),
    }
}

fn parse_usize_opt(
    sub_args: &[String],
    k: &mut usize,
    cmd: &str,
    flag: &str,
    inline_val: Option<&str>,
) -> Result<usize, i32> {
    let val_s = if let Some(v) = inline_val {
        v
    } else {
        *k += 1;
        let Some(v) = sub_args.get(*k) else {
            maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
            eprintln!("zmap {cmd}: {flag} requires an integer");
            return Err(2);
        };
        v.as_str()
    };
    val_s.parse::<usize>().map_err(|_| {
        maybe_record_cli_error_detail(CliErrCategory::Arg, "bad-number");
        eprintln!("zmap {cmd}: {flag} requires a non-negative integer");
        2
    })
}

fn try_parse_depth_opt(
    sub_args: &[String],
    k: &mut usize,
    cmd: &str,
    out: &mut Option<usize>,
) -> Option<Result<(), i32>> {
    let cur = sub_args[*k].as_str();
    let inline = cur
        .strip_prefix("--depth=")
        .or_else(|| cur.strip_prefix("--max-depth="))
        .or_else(|| cur.strip_prefix("--maxdepth="))
        .or_else(|| {
            cur.strip_prefix("-d")
                .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        });
    if matches!(cur, "-d" | "--depth" | "--max-depth" | "--maxdepth") || inline.is_some() {
        return Some(parse_usize_opt(sub_args, k, cmd, cur, inline).map(|n| {
            *out = Some(n.max(1));
        }));
    }
    None
}

fn try_parse_budget_opt(
    sub_args: &[String],
    k: &mut usize,
    cmd: &str,
    out: &mut Option<usize>,
) -> Option<Result<(), i32>> {
    let cur = sub_args[*k].as_str();
    let inline = cur
        .strip_prefix("--budget=")
        .or_else(|| cur.strip_prefix("--tokens="))
        .or_else(|| cur.strip_prefix("--max-tokens="))
        .or_else(|| cur.strip_prefix("--token-budget="))
        .or_else(|| {
            cur.strip_prefix("-b")
                .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        });
    if matches!(cur, "-b" | "--budget" | "--tokens" | "--max-tokens" | "--token-budget")
        || inline.is_some()
    {
        return Some(parse_usize_opt(sub_args, k, cmd, cur, inline).map(|n| {
            *out = Some(n);
        }));
    }
    None
}

fn try_parse_limit_or_lang(
    sub_args: &[String],
    k: &mut usize,
    cmd: &str,
    limit: &mut Option<usize>,
    lang_mask: &mut u64,
    has_lang: &mut bool,
) -> Option<Result<(), i32>> {
    let cur = sub_args[*k].as_str();
    let limit_inline = cur
        .strip_prefix("--limit=")
        .or_else(|| cur.strip_prefix("--max-count="))
        .or_else(|| cur.strip_prefix("--max="))
        .or_else(|| cur.strip_prefix("--top="))
        .or_else(|| cur.strip_prefix("--head="))
        .or_else(|| {
            cur.strip_prefix("-n")
                .filter(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        });
    if matches!(cur, "-n" | "--limit" | "--max-count" | "--max" | "--top" | "--head")
        || limit_inline.is_some()
    {
        return Some(parse_usize_opt(sub_args, k, cmd, cur, limit_inline).map(|n| {
            *limit = Some(n);
        }));
    }
    let lang_inline = cur.strip_prefix("--lang=").or_else(|| cur.strip_prefix("--language="));
    if matches!(cur, "-l" | "--lang" | "--language") || lang_inline.is_some() {
        let val_s = if let Some(v) = lang_inline {
            v
        } else {
            *k += 1;
            let Some(v) = sub_args.get(*k) else {
                maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                eprintln!("zmap {cmd}: {cur} requires a language name");
                return Some(Err(2));
            };
            v.as_str()
        };
        let Some(m) = parse_lang_mask_strict(val_s) else {
            maybe_record_cli_error_detail(CliErrCategory::Arg, "bad-lang");
            eprintln!(
                "zmap {cmd}: unknown language '{val_s}' (supported: rust, ts, tsx, js, py, go, c, cpp, java, sol, sql)"
            );
            return Some(Err(2));
        };
        if !*has_lang {
            *has_lang = true;
            *lang_mask = m;
        } else if *lang_mask != u64::MAX && m != u64::MAX {
            *lang_mask |= m;
        }
        return Some(Ok(()));
    }
    None
}

fn try_parse_kind_or_type(
    sub_args: &[String],
    k: &mut usize,
    cmd: &str,
    kind_mask: &mut u32,
    has_kind: &mut bool,
    lang_mask: &mut u64,
    has_lang: &mut bool,
) -> Option<Result<(), i32>> {
    let cur = sub_args[*k].as_str();
    let inline = cur.strip_prefix("--kind=").or_else(|| cur.strip_prefix("--type="));
    let is_kind_only = matches!(cur, "-k" | "--kind") || cur.starts_with("--kind=");
    let is_type_ambig = matches!(cur, "-t" | "--type") || cur.starts_with("--type=");
    if !is_kind_only && !is_type_ambig {
        return None;
    }
    let val_s = if let Some(v) = inline {
        v
    } else {
        *k += 1;
        let Some(v) = sub_args.get(*k) else {
            maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
            eprintln!("zmap {cmd}: {cur} requires a symbol kind or language");
            return Some(Err(2));
        };
        v.as_str()
    };
    if let Some(km) = parse_kind_mask(val_s) {
        if !*has_kind {
            *has_kind = true;
            *kind_mask = km;
        } else if *kind_mask != u32::MAX && km != u32::MAX {
            *kind_mask |= km;
        }
        return Some(Ok(()));
    }
    if is_type_ambig && let Some(lm) = parse_lang_mask_strict(val_s) {
        if !*has_lang {
            *has_lang = true;
            *lang_mask = lm;
        } else if *lang_mask != u64::MAX && lm != u64::MAX {
            *lang_mask |= lm;
        }
        return Some(Ok(()));
    }
    maybe_record_cli_error_detail(CliErrCategory::Arg, "bad-kind");
    eprintln!(
        "zmap {cmd}: unknown symbol kind '{val_s}' (expected fn, method, struct, class, enum, trait, type, const, mod, table)"
    );
    Some(Err(2))
}

fn try_parse_str_flag(
    sub_args: &[String],
    k: &mut usize,
    cmd: &str,
    shorts_and_longs: &[&str],
    prefixes: &[&str],
    value_label: &str,
    out: &mut Option<String>,
) -> Option<Result<(), i32>> {
    let cur = sub_args[*k].as_str();
    for &pfx in prefixes {
        if let Some(v) = cur.strip_prefix(pfx) {
            if v.is_empty() {
                maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                eprintln!("zmap {cmd}: {cur} requires a {value_label}");
                return Some(Err(2));
            }
            *out = Some(v.to_string());
            return Some(Ok(()));
        }
    }
    if shorts_and_longs.contains(&cur) {
        *k += 1;
        let Some(v) = sub_args.get(*k).filter(|v| !v.is_empty()) else {
            maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
            eprintln!("zmap {cmd}: {cur} requires a {value_label}");
            return Some(Err(2));
        };
        *out = Some(v.clone());
        return Some(Ok(()));
    }
    None
}

fn expand_multi_sym_arg(raw: &str, out: &mut Vec<String>) {
    if !raw.contains([',', '|'])
        || raw.contains(['(', ')', '<', '>', '[', ']', '{', '}'])
        || raw.contains("operator")
    {
        out.push(raw.to_string());
        return;
    }
    if let Some((fpart, sympart)) = crate::query::parse_slice_spec(raw)
        && crate::query::looks_like_file_path(fpart)
        && !fpart.contains([',', '|'])
        && sympart.contains([',', '|'])
    {
        let parts: Vec<&str> =
            sympart.split([',', '|']).map(str::trim).filter(|s| !s.is_empty()).collect();
        if parts.len() >= 2 {
            for p in parts {
                out.push(format!("{fpart}:{p}"));
            }
            return;
        }
    }
    if !raw.contains(['/', '\\']) {
        let parts: Vec<&str> =
            raw.split([',', '|']).map(str::trim).filter(|s| !s.is_empty()).collect();
        if parts.len() >= 2 {
            for p in parts {
                out.push(p.to_string());
            }
            return;
        }
    }
    out.push(raw.to_string());
}

fn qualify_with_scope_and_file(raw_sym: &str, scope: Option<&str>, file: Option<&str>) -> String {
    let with_scope = if let Some(sc) = scope.filter(|s| !s.is_empty())
        && !raw_sym.contains("::")
        && !raw_sym.contains('.')
        && !raw_sym.contains(':')
        && !raw_sym.contains('/')
        && !raw_sym.contains('#')
    {
        format!("{sc}.{raw_sym}")
    } else {
        raw_sym.to_string()
    };
    let already_has_file = with_scope.contains('/')
        || with_scope.contains('\\')
        || crate::query::parse_slice_spec(&with_scope)
            .is_some_and(|(fp, _)| fp.contains('.') || fp.contains('/') || fp.contains('\\'));
    if let Some(fp) = file.filter(|f| !f.is_empty())
        && !already_has_file
    {
        format!("{fp}:{with_scope}")
    } else {
        with_scope
    }
}

fn lexical_path_stays_in_root(work_dir: &Path, ws_root: &Path, raw_path: &Path) -> bool {
    use std::path::Component;
    let joined =
        if raw_path.is_absolute() { raw_path.to_path_buf() } else { work_dir.join(raw_path) };
    let mut norm = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                norm.pop();
            }
            other => norm.push(other.as_os_str()),
        }
    }
    norm.starts_with(ws_root)
}

fn resolve_target_and_subpath(work_dir: &Path, raw_path: &str) -> (PathBuf, Option<String>) {
    let p_in = Path::new(raw_path);
    let cand = if p_in.is_absolute() { p_in.to_path_buf() } else { work_dir.join(p_in) };
    let Ok(canon_cand) = std::fs::canonicalize(&cand) else {
        let sub = raw_path.replace('\\', "/");
        return (work_dir.to_path_buf(), (!sub.is_empty()).then_some(sub));
    };
    let cand_is_dir = canon_cand.is_dir();
    let cand_dir = if cand_is_dir {
        canon_cand.clone()
    } else {
        canon_cand.parent().unwrap_or(&canon_cand).to_path_buf()
    };

    let wd_canon = std::fs::canonicalize(work_dir).unwrap_or_else(|_| work_dir.to_path_buf());
    let wd_umbrella = sys::is_umbrella_dir(&wd_canon);
    let wd_ws = (!wd_umbrella).then(|| crate::git::discover_workspace(&wd_canon).ok()).flatten();
    if let Some(ref w) = wd_ws
        && lexical_path_stays_in_root(&wd_canon, &w.root, p_in)
        && !canon_cand.starts_with(&w.root)
    {
        // Never follow an in-workspace symlink out of `w.root` into an external directory!
        let sub = raw_path.replace('\\', "/");
        return (work_dir.to_path_buf(), (!sub.is_empty()).then_some(sub));
    }
    let cand_ws = crate::git::discover_workspace(&cand_dir).ok();

    let use_work_dir = match (&wd_ws, &cand_ws) {
        (Some(w), Some(c)) if w.git_dir.is_some() && c.git_dir.is_some() => w.root == c.root,
        (Some(w), Some(c)) if w.git_dir.is_none() && c.git_dir.is_none() => {
            cand_dir.starts_with(&w.root)
        }
        _ => false,
    };

    let (chosen_target, chosen_root) = if use_work_dir {
        let root = wd_ws.map_or_else(|| wd_canon.clone(), |w| w.root);
        (work_dir.to_path_buf(), root)
    } else {
        let root = cand_ws.map_or_else(|| cand_dir.clone(), |c| c.root);
        (cand_dir, root)
    };

    let sub_opt = if let Ok(rel) = canon_cand.strip_prefix(&chosen_root) {
        let s = rel.to_string_lossy().replace('\\', "/");
        let trimmed = s.trim_matches('/');
        if trimmed.is_empty() {
            None
        } else if cand_is_dir {
            Some(format!("{trimmed}/"))
        } else {
            Some(trimmed.to_string())
        }
    } else {
        None
    };
    (chosen_target, sub_opt)
}

fn resolve_target_root_for_scope(work_dir: &Path, raw_scope: &str) -> Option<(PathBuf, PathBuf)> {
    let probe = parse_slice_spec(raw_scope).map_or(raw_scope, |(fp, _)| fp);
    if Path::new(probe).exists() || work_dir.join(probe).exists() {
        let target = resolve_target_and_subpath(work_dir, probe).0;
        let root =
            crate::git::discover_workspace(&target).map_or_else(|_| target.clone(), |w| w.root);
        Some((target, root))
    } else {
        None
    }
}

fn prefix_multi_ws_outline(ws_root: &Path, body: &str, json: bool) -> String {
    let Some(rn) = ws_root.file_name().and_then(|n| n.to_str()).filter(|s| !s.is_empty()) else {
        return body.to_string();
    };
    if json {
        let esc_rn = sys::json_escape(rn);
        return body.replace("{\"path\":\"", &format!("{{\"path\":\"{esc_rn}/"));
    }
    let mut out = String::with_capacity(body.len() + 64);
    for line in body.lines() {
        if !line.is_empty() && !line.starts_with(' ') && line.ends_with(':') {
            out.push_str(rn);
            out.push('/');
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn split_trailing_path_arg<'a>(
    work_dir: &Path,
    pos_args: &'a [&'a str],
) -> (&'a [&'a str], Option<&'a str>, Option<PathBuf>) {
    if pos_args.len() >= 2
        && let Some(&last) = pos_args.last()
        && !last.contains(':')
        && !last.contains('#')
    {
        let p = Path::new(last);
        let cand = if p.is_absolute() { p.to_path_buf() } else { work_dir.join(p) };
        if cand.is_dir()
            || (cand.is_file()
                && (last.contains('/')
                    || last.contains('\\')
                    || crate::model::Lang::from_path(p).is_some()))
        {
            return (&pos_args[..pos_args.len() - 1], Some(last), None);
        }
        if pos_args.len() == 2
            && (last.contains('/') || last.contains('\\') || last.starts_with('.'))
            && !cand.exists()
        {
            return (&pos_args[..pos_args.len() - 1], None, Some(cand));
        }
    }
    (pos_args, None, None)
}

fn dir_from_abs_file_spec(work_dir: &Path, spec: &str) -> Option<PathBuf> {
    let (fpart, _) = crate::query::parse_slice_spec(spec)?;
    if Path::new(fpart).is_absolute() || Path::new(fpart).exists() || work_dir.join(fpart).exists()
    {
        return Some(resolve_target_and_subpath(work_dir, fpart).0);
    }
    let mut anc = Path::new(fpart).parent();
    while let Some(p) = anc {
        if !p.as_os_str().is_empty() && p != Path::new(".") && p != Path::new("..") {
            let s = p.to_string_lossy();
            if Path::new(p).exists() || work_dir.join(p).exists() {
                return Some(resolve_target_and_subpath(work_dir, &s).0);
            }
        }
        anc = p.parent();
    }
    None
}

fn try_parse_context_opt(
    sub_args: &[String],
    k: &mut usize,
    cmd: &str,
    pad_before: &mut u32,
    pad_after: &mut u32,
) -> Option<Result<(), i32>> {
    let cur = sub_args[*k].as_str();
    #[derive(Clone, Copy)]
    enum CtxKind {
        Both,
        Before,
        After,
    }
    let (kind, inline) = if matches!(cur, "-C" | "--context") {
        (CtxKind::Both, None)
    } else if let Some(v) = cur.strip_prefix("--context=").or_else(|| {
        cur.strip_prefix("-C").filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
    }) {
        (CtxKind::Both, Some(v))
    } else if matches!(cur, "-B" | "--before-context") {
        (CtxKind::Before, None)
    } else if let Some(v) = cur.strip_prefix("--before-context=").or_else(|| {
        cur.strip_prefix("-B").filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
    }) {
        (CtxKind::Before, Some(v))
    } else if matches!(cur, "-A" | "--after-context") {
        (CtxKind::After, None)
    } else {
        let v = cur.strip_prefix("--after-context=").or_else(|| {
            cur.strip_prefix("-A")
                .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        })?;
        (CtxKind::After, Some(v))
    };
    Some(parse_usize_opt(sub_args, k, cmd, cur, inline).map(|n| {
        let lines = (n as u32).min(10_000);
        match kind {
            CtxKind::Both => {
                *pad_before = lines;
                *pad_after = lines;
            }
            CtxKind::Before => *pad_before = lines,
            CtxKind::After => *pad_after = lines,
        }
    }))
}

pub fn run_from_args(args: Vec<String>) -> i32 {
    let arg0 = args.first().map(|s| s.as_str()).unwrap_or("zmap");
    let raw = args.get(1..).unwrap_or(&[]);
    if let Some(shim_kind) = ShimKind::from_arg0(arg0) {
        return run_shim(shim_kind, raw);
    }

    if raw.is_empty() {
        return write_stdout(HELP_TEXT);
    }

    if raw[0] == "--shim" {
        if raw.len() < 2 {
            eprintln!("zmap: --shim requires ctags, etags, readtags, or ast-grep");
            return 2;
        }
        let Some(sk) = ShimKind::from_arg0(&raw[1]) else {
            eprintln!("zmap: unknown shim '{}'", raw[1]);
            return 2;
        };
        let rest = if raw.get(2).map(|s| s.as_str()) == Some("--") { &raw[3..] } else { &raw[2..] };
        return run_shim(sk, rest);
    }

    let mut cwd: Option<PathBuf> = None;
    let mut agent_home: Option<PathBuf> = None;
    let mut json = false;
    let mut force_rebuild = false;
    let mut fix = false;
    let mut shims = false;
    let mut clear_st = false;
    let mut doctor = false;
    let mut verify = false;
    let mut bench = false;
    let mut audit_agents = false;
    let mut unwire_agents = false;
    let mut stats_cmd = false;
    let mut update_cmd = false;
    let mut update_check = false;
    let mut update_force = false;
    let mut update_quiet = false;
    let mut autoupdate_arg: Option<String> = None;
    let mut telemetry_arg: Option<String> = None;
    let mut cache_arg: Option<String> = None;
    let mut rem: Vec<String> = Vec::with_capacity(raw.len());

    let mut i = 0usize;
    while i < raw.len() {
        let a = raw[i].as_str();
        match a {
            "--" => {
                if !rem.is_empty() {
                    rem.push("--".to_string());
                }
                rem.extend_from_slice(&raw[i + 1..]);
                break;
            }
            "-h" | "--help" | "help" if rem.is_empty() && !update_cmd => {
                return write_stdout(HELP_TEXT);
            }
            "-V" | "--version" | "version" if rem.is_empty() && !update_cmd => {
                return write_stdout(&format!("zmap {}\n", env!("CARGO_PKG_VERSION")));
            }
            "-C" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                    eprintln!("zmap: -C requires a directory or line count");
                    return 2;
                };
                if rem.is_empty() || v.parse::<usize>().is_err() {
                    cwd = Some(PathBuf::from(v));
                } else {
                    rem.push("-C".to_string());
                    rem.push(v.clone());
                }
            }
            s if s.starts_with("-C") && s.len() > 2 => {
                let v = &s[2..];
                if rem.is_empty() || v.parse::<usize>().is_err() {
                    cwd = Some(PathBuf::from(v));
                } else {
                    rem.push(s.to_string());
                }
            }
            "--cwd" | "--repo" | "--root" | "--dir" | "--workspace" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                    eprintln!("zmap: {a} requires a directory");
                    return 2;
                };
                cwd = Some(PathBuf::from(v));
            }
            s if s.starts_with("--cwd=")
                || s.starts_with("--repo=")
                || s.starts_with("--root=")
                || s.starts_with("--dir=")
                || s.starts_with("--workspace=") =>
            {
                let v = s.split_once('=').map_or("", |(_, v)| v);
                if v.is_empty() {
                    maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                    eprintln!("zmap: option requires a directory");
                    return 2;
                }
                cwd = Some(PathBuf::from(v));
            }
            "--home" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                    eprintln!("zmap: --home requires a directory");
                    return 2;
                };
                agent_home = Some(PathBuf::from(v));
            }
            s if s.starts_with("--home=") => {
                let v = &s["--home=".len()..];
                if v.is_empty() {
                    maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                    eprintln!("zmap: --home requires a directory");
                    return 2;
                }
                agent_home = Some(PathBuf::from(v));
            }
            "--json" => json = true,
            "--format" | "--output" | "-o" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                    eprintln!("zmap: {a} requires json or text");
                    return 2;
                };
                match v.to_ascii_lowercase().as_str() {
                    "json" | "jsonl" | "ndjson" => json = true,
                    "text" | "plain" | "human" | "pretty" | "-" => json = false,
                    _ => {
                        maybe_record_cli_error_detail(CliErrCategory::Arg, "cli-error");
                        eprintln!("zmap: {a} expects json or text");
                        return 2;
                    }
                }
            }
            s if s.starts_with("--format=") || s.starts_with("--output=") => {
                let v = s.split_once('=').map_or("", |(_, v)| v);
                match v.to_ascii_lowercase().as_str() {
                    "json" | "jsonl" | "ndjson" => json = true,
                    "text" | "plain" | "human" | "pretty" | "-" => json = false,
                    _ => {
                        maybe_record_cli_error_detail(CliErrCategory::Arg, "cli-error");
                        eprintln!("zmap: --format expects json or text");
                        return 2;
                    }
                }
            }
            "--color" | "--no-color" | "-q" | "--quiet" => {}
            s if s.starts_with("--color=") => {}
            "--rebuild" | "--refresh" | "--reindex" => force_rebuild = true,
            "--fix" => fix = true,
            "--shims" => shims = true,
            "--no-shims" => shims = false,
            "--doctor" => doctor = true,
            "--verify" => verify = true,
            "--bench" => bench = true,
            "--audit-agents" => audit_agents = true,
            "--unwire-agents" => unwire_agents = true,
            "--stats" => stats_cmd = true,
            "--clear-stats" => clear_st = true,
            "--update" | "--self-update" => update_cmd = true,
            "--check" => update_check = true,
            "--force" => update_force = true,
            "--quiet-auto" => update_quiet = true,
            "--auto-update" => {
                let mode = match raw.get(i + 1).map(String::as_str) {
                    Some("on" | "off" | "status") => {
                        i += 1;
                        raw[i].clone()
                    }
                    Some(bad) if !bad.starts_with('-') => {
                        eprintln!("zmap: --auto-update expects on, off, or status");
                        return 2;
                    }
                    _ => "status".to_string(),
                };
                autoupdate_arg = Some(mode);
            }
            s if s.starts_with("--auto-update=") => {
                let v = &s["--auto-update=".len()..];
                if !matches!(v, "on" | "off" | "status") {
                    eprintln!("zmap: --auto-update expects on, off, or status");
                    return 2;
                }
                autoupdate_arg = Some(v.to_string());
            }
            "--telemetry" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    eprintln!("zmap: --telemetry requires on, off, or status");
                    return 2;
                };
                telemetry_arg = Some(v.clone());
            }
            s if s.starts_with("--telemetry=") => {
                let v = &s["--telemetry=".len()..];
                if v.is_empty() {
                    eprintln!("zmap: --telemetry requires on, off, or status");
                    return 2;
                }
                telemetry_arg = Some(v.to_string());
            }
            "--cache" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    eprintln!("zmap: --cache requires status, prune, or clear");
                    return 2;
                };
                cache_arg = Some(v.clone());
            }
            s if s.starts_with("--cache=") => {
                let v = &s["--cache=".len()..];
                if v.is_empty() {
                    eprintln!("zmap: --cache requires status, prune, or clear");
                    return 2;
                }
                cache_arg = Some(v.to_string());
            }
            _ => rem.push(raw[i].clone()),
        }
        i += 1;
    }

    if rem.first().is_some_and(|s| matches!(s.as_str(), "self-update" | "update")) {
        update_cmd = true;
        rem.remove(0);
    }

    if update_cmd {
        if !rem.is_empty() {
            eprintln!("usage: zmap --update [--check] [--force]");
            return 2;
        }
        return match run_update_cli(update_check, update_force, update_quiet, json) {
            Ok(s) if s.is_empty() => 0,
            Ok(s) => write_stdout(&s),
            Err((code, msg)) => {
                eprintln!("{msg}");
                code
            }
        };
    }

    if let Some(amode) = autoupdate_arg {
        return match run_autoupdate_cli(&amode, json) {
            Ok(s) => write_stdout(&s),
            Err((code, msg)) => {
                eprintln!("{msg}");
                code
            }
        };
    }

    maybe_spawn_background_autoupdate();

    let work_dir = match cwd {
        Some(d) => d,
        None => match std::env::current_dir() {
            Ok(d) => d,
            Err(e) => return map_io_err(&e),
        },
    };

    if let Some(first) = rem.first().map(String::as_str)
        && matches!(first, "stats" | "doctor" | "verify" | "bench" | "status" | "--status")
        && !work_dir.join(first).exists()
    {
        match first {
            "stats" => stats_cmd = true,
            "doctor" => doctor = true,
            "verify" => verify = true,
            "bench" => bench = true,
            "status" | "--status" if cache_arg.is_none() => {
                cache_arg = Some("status".to_string());
            }
            _ => {}
        }
        rem.remove(0);
    }

    if let Some(tmode) = telemetry_arg {
        return match tmode.as_str() {
            "on" | "off" => match set_telemetry(tmode == "on") {
                Ok(l) if json => {
                    write_stdout(&format!("{{\"telemetry_enabled\":{}}}\n", l.telemetry_enabled))
                }
                Ok(l) => write_stdout(&format!(
                    "zmap local redacted telemetry: {}\n",
                    if l.telemetry_enabled { "enabled" } else { "disabled" }
                )),
                Err(e) => map_io_err(&e),
            },
            "status" => {
                let l = load_ledger();
                if json {
                    write_stdout(&format!("{{\"telemetry_enabled\":{}}}\n", l.telemetry_enabled))
                } else {
                    write_stdout(&format!(
                        "zmap local telemetry: {}\n",
                        if l.telemetry_enabled { "on" } else { "off" }
                    ))
                }
            }
            _ => {
                eprintln!("zmap: --telemetry expects on, off, or status");
                2
            }
        };
    }

    if clear_st {
        if let Err(e) = clear_stats() {
            return map_io_err(&e);
        }
        if !stats_cmd {
            return write_stdout(if json {
                "{\"cleared\":true}\n"
            } else {
                "zmap stats cleared\n"
            });
        }
    }

    if stats_cmd {
        let l = load_ledger();
        let direct_q = l.total_queries.saturating_sub(l.shim_queries);
        if json {
            return write_stdout(&format_ledger_json(&l));
        }
        let ag_fast = l.ag_narrowed_idx + l.ag_narrowed_zrg + l.ag_empty + l.ag_small_files;
        let ag_fb = l.ag_fb_subcmd
            + l.ag_fb_rewrite_cfg
            + l.ag_fb_dollar_nolang
            + l.ag_fb_over_cap
            + l.ag_fb_no_anchor
            + l.ag_fb_flag;
        let cli_err_disp = if l.cli_errors > 0 && !l.last_cli_err_hint.is_empty() {
            format!(
                "{} (subcmd={}, flag={}, arg={}, last={} [{}q ago])",
                l.cli_errors,
                l.cli_err_subcmd,
                l.cli_err_flag,
                l.cli_err_arg,
                l.last_cli_err_hint,
                l.queries_since_err
            )
        } else {
            l.cli_errors.to_string()
        };
        let slice_miss_disp = if l.miss_slice > 0 {
            format!(
                "{} [file={}, sym={}, bare={}, line={}]",
                l.miss_slice,
                l.miss_slice_file,
                l.miss_slice_sym,
                l.miss_slice_bare,
                l.miss_slice_line
            )
        } else {
            "0".to_string()
        };
        let last_miss_disp = if l.last_miss_hint.is_empty() {
            String::new()
        } else {
            format!(", last_miss={} [{}q ago]", l.last_miss_hint, l.queries_since_miss)
        };
        let cold_disp = if l.cold_initial + l.cold_changed + l.cold_forced > 0 {
            format!(
                "{} cold builds [init={}, chg={}, force={}]",
                l.cold_builds, l.cold_initial, l.cold_changed, l.cold_forced
            )
        } else {
            format!("{} cold builds", l.cold_builds)
        };
        return write_stdout(&format!(
            "ZenMap Local Stats (telemetry: {}):\n  Queries      : {} ({} direct, {} wrapper; {} warm, {}, {} worktree pool hits)\n  Direct mix   : outline={}, files={}, def={} (miss={}), refs={} (miss={}), impact={} (miss={}), slice={} (miss={}), cli_err={}, qual_miss={}{}\n  Wrapper mix  : ast-grep fast={} (idx={}, zrg={}, empty={}, <=2f={}), ast-grep passthrough={} (subcmd={}, rw/cfg={}, $={}, >cap={}, no_anc={}, flag={}), ctags={} (fb={}), readtags={}\n  Tokens saved : ~{} est. tokens ({} emitted)\n  Total time   : {:.2} ms (direct {:.2} ms, wrapper {:.2} ms, cold {:.2} ms, max {:.2} ms)\n",
            if l.telemetry_enabled { "on" } else { "off" },
            l.total_queries,
            direct_q,
            l.shim_queries,
            l.warm_hits,
            cold_disp,
            l.worktree_pool_hits,
            l.cmd_outline,
            l.cmd_files,
            l.cmd_def,
            l.miss_def,
            l.cmd_refs,
            l.miss_refs,
            l.cmd_impact,
            l.miss_impact,
            l.cmd_slice,
            slice_miss_disp,
            cli_err_disp,
            l.miss_qualified,
            last_miss_disp,
            ag_fast,
            l.ag_narrowed_idx,
            l.ag_narrowed_zrg,
            l.ag_empty,
            l.ag_small_files,
            ag_fb,
            l.ag_fb_subcmd,
            l.ag_fb_rewrite_cfg,
            l.ag_fb_dollar_nolang,
            l.ag_fb_over_cap,
            l.ag_fb_no_anchor,
            l.ag_fb_flag,
            l.shim_ctags,
            l.shim_ctags_fb,
            l.shim_readtags,
            l.est_tokens_saved,
            l.est_tokens_emitted,
            (l.total_elapsed_us as f64) / 1000.0,
            (l.direct_elapsed_us as f64) / 1000.0,
            (l.shim_elapsed_us as f64) / 1000.0,
            (l.cold_build_elapsed_us as f64) / 1000.0,
            (l.max_elapsed_us as f64) / 1000.0,
        ));
    }

    if let Some(cmode) = cache_arg {
        let Ok(cdir) = sys::ensure_cache_root() else {
            eprintln!("zmap: unable to resolve cache directory");
            return 1;
        };
        let mode = match cmode.as_str() {
            "status" => crate::index::CachePruneMode::StatusOnly,
            "prune" => crate::index::CachePruneMode::PruneExpired,
            "clear" => crate::index::CachePruneMode::ClearAll,
            _ => {
                eprintln!("zmap: --cache expects status, prune, or clear");
                return 2;
            }
        };
        return match prune_cache_dir(&cdir, mode) {
            Ok(sum) if json => write_stdout(&format!(
                "{{\"cache_dir\":\"{}\",\"files\":{},\"total_bytes\":{},\"removed_files\":{},\"removed_bytes\":{}}}\n",
                sys::json_escape(&cdir.to_string_lossy()),
                sum.files,
                sum.total_bytes,
                sum.removed_files,
                sum.removed_bytes
            )),
            Ok(sum) => write_stdout(&format!(
                "Cache {}: {} live files ({:.2} MiB), removed {} files ({:.2} MiB)\n",
                sys::sanitize_tty_str(&cdir.to_string_lossy(), io::stdout().is_terminal()),
                sum.files,
                (sum.total_bytes as f64) / (1024.0 * 1024.0),
                sum.removed_files,
                (sum.removed_bytes as f64) / (1024.0 * 1024.0)
            )),
            Err(e) => map_io_err(&e),
        };
    }

    if audit_agents {
        return run_audit_agents(agent_home.as_deref(), fix, shims, json)
            .map_or_else(|e| map_io_err(&e), |s| write_stdout(&s));
    }
    if unwire_agents {
        return run_unwire_agents(agent_home.as_deref())
            .map_or_else(|e| map_io_err(&e), |s| write_stdout(&s));
    }
    if doctor {
        let target = rem.first().map(PathBuf::from).unwrap_or(work_dir);
        return run_doctor(&target, json).map_or_else(|e| map_io_err(&e), |s| write_stdout(&s));
    }
    if verify {
        let target = rem.first().map(PathBuf::from).unwrap_or(work_dir);
        return match run_verify(&target, json) {
            Ok((s, ok)) => {
                let _ = write_stdout(&s);
                if ok { 0 } else { 1 }
            }
            Err(e) => map_io_err(&e),
        };
    }
    if bench {
        let target = rem.first().map(PathBuf::from).unwrap_or(work_dir);
        return run_bench(&target, json).map_or_else(|e| map_io_err(&e), |s| write_stdout(&s));
    }

    if rem.is_empty() {
        return write_stdout(HELP_TEXT);
    }

    let is_known_sub_tok = |s: &str| {
        matches!(
            s,
            "outline"
                | "map"
                | "symbols"
                | "tree"
                | "overview"
                | "structure"
                | "def"
                | "defs"
                | "find"
                | "search"
                | "lookup"
                | "symbol"
                | "sym"
                | "locate"
                | "refs"
                | "callers"
                | "who-calls"
                | "incoming"
                | "impls"
                | "implementations"
                | "subtypes"
                | "usages"
                | "references"
                | "uses"
                | "impact"
                | "blast"
                | "deps"
                | "dependents"
                | "slice"
                | "show"
                | "view"
                | "read"
                | "body"
                | "snippet"
                | "extract"
                | "inspect"
                | "files"
                | "ls"
                | "list-files"
                | "index"
                | "build"
                | "warm"
                | "sig"
                | "sigs"
                | "signatures"
        )
    };
    if rem[0].starts_with('-') {
        let mut fi = 0usize;
        while fi < rem.len() && rem[fi].starts_with('-') {
            let tok = rem[fi].as_str();
            if tok == "--" {
                break;
            }
            let takes_val = matches!(
                tok,
                "-d" | "--depth"
                    | "--max-depth"
                    | "--maxdepth"
                    | "-b"
                    | "--budget"
                    | "--tokens"
                    | "--max-tokens"
                    | "--token-budget"
                    | "-l"
                    | "--lang"
                    | "--language"
                    | "-k"
                    | "--kind"
                    | "-t"
                    | "--type"
                    | "-n"
                    | "--limit"
                    | "--max-count"
                    | "--max"
                    | "--top"
                    | "--head"
                    | "-f"
                    | "--file"
                    | "--path"
                    | "-s"
                    | "--scope"
                    | "-L"
                    | "--lines"
                    | "--line"
                    | "--range"
                    | "-C"
                    | "-A"
                    | "-B"
                    | "--context"
            );
            fi += if takes_val { 2 } else { 1 };
        }
        if fi > 0
            && fi < rem.len()
            && is_known_sub_tok(rem[fi].as_str())
            && !work_dir.join(&rem[fi]).exists()
        {
            let promoted = rem.remove(fi);
            rem.insert(0, promoted);
        } else if rem[0].starts_with("--") && is_known_sub_tok(&rem[0][2..]) {
            rem[0].drain(..2);
        }
    }

    let raw_sub = rem[0].as_str();
    let is_known_sub = is_known_sub_tok(raw_sub);
    let (sub, sub_args): (&str, &[String]) = if is_known_sub {
        if matches!(raw_sub, "sig" | "sigs" | "signatures") {
            let resolved = if let Some(first_arg) = rem[1..].iter().find(|a| !a.starts_with('-'))
                && !work_dir.join(first_arg).is_dir()
                && !first_arg.ends_with('/')
                && crate::model::Lang::from_path_bytes(first_arg.as_bytes()).is_none()
            {
                "def"
            } else {
                "outline"
            };
            (resolved, &rem[1..])
        } else {
            (raw_sub, &rem[1..])
        }
    } else if !raw_sub.starts_with('-')
        && parse_slice_spec(raw_sub).is_some_and(|(fp, _)| looks_like_file_path(fp))
    {
        ("slice", &rem[..])
    } else if work_dir.join(raw_sub).exists()
        || raw_sub == "."
        || is_implicit_outline_flag(raw_sub)
        || (!raw_sub.starts_with('-')
            && (crate::model::Lang::from_path_bytes(raw_sub.as_bytes()).is_some()
                || raw_sub.contains('/')
                || has_glob_meta(raw_sub)))
    {
        ("outline", &rem[..])
    } else {
        (raw_sub, &rem[1..])
    };
    if sub_args.iter().take_while(|a| a.as_str() != "--").any(|a| a == "-h" || a == "--help") {
        return write_stdout(HELP_TEXT);
    }
    let tty = io::stdout().is_terminal();
    let t0 = Instant::now();

    match sub {
        "outline" | "map" | "symbols" | "tree" | "overview" | "structure" => {
            let mut scope_args: Vec<String> = Vec::new();
            let mut file_flag_arg: Option<String> = None;
            let mut max_depth: Option<usize> = None;
            let mut exported_only = false;
            let mut no_tests = false;
            let mut no_sigs = false;
            let mut token_budget: Option<usize> = None;
            let mut limit: Option<usize> = None;
            let (mut lang_mask, mut has_lang) = (u64::MAX, false);
            let (mut kind_mask, mut has_kind) = (u32::MAX, false);
            let (mut ign_b, mut ign_a) = (0u32, 0u32);
            let mut end_opts = false;
            let mut k = 0usize;
            while k < sub_args.len() {
                let cur = sub_args[k].as_str();
                if !end_opts && cur == "--" {
                    end_opts = true;
                    k += 1;
                    continue;
                }
                if !end_opts {
                    if let Some(res) = try_parse_limit_or_lang(
                        sub_args,
                        &mut k,
                        "outline",
                        &mut limit,
                        &mut lang_mask,
                        &mut has_lang,
                    )
                    .or_else(|| {
                        try_parse_kind_or_type(
                            sub_args,
                            &mut k,
                            "outline",
                            &mut kind_mask,
                            &mut has_kind,
                            &mut lang_mask,
                            &mut has_lang,
                        )
                    })
                    .or_else(|| try_parse_depth_opt(sub_args, &mut k, "outline", &mut max_depth))
                    .or_else(|| {
                        try_parse_budget_opt(sub_args, &mut k, "outline", &mut token_budget)
                    })
                    .or_else(|| {
                        try_parse_context_opt(sub_args, &mut k, "outline", &mut ign_b, &mut ign_a)
                    })
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "outline",
                            &["-f", "--file", "--path"],
                            &["--file=", "--path="],
                            "path",
                            &mut file_flag_arg,
                        )
                    }) {
                        if let Err(c) = res {
                            return c;
                        }
                        if let Some(fp) = file_flag_arg.take() {
                            scope_args.push(fp);
                        }
                        k += 1;
                        continue;
                    }
                    match cur {
                        "--exported" | "-e" | "--public" => exported_only = true,
                        "--all" | "-a" => {
                            exported_only = false;
                            no_tests = false;
                        }
                        "--no-tests" => no_tests = true,
                        "--tests" | "--include-tests" => no_tests = false,
                        "--no-sigs" | "--names-only" => no_sigs = true,
                        "-s" | "--signatures" | "-i" | "--ignore-case" | "--warm" | "--index" => {}
                        other if other.starts_with('-') => {
                            maybe_record_cli_error_detail(CliErrCategory::Flag, other);
                            eprintln!("zmap outline: unknown option '{other}'");
                            return 2;
                        }
                        path_s => scope_args.push(path_s.to_string()),
                    }
                } else {
                    scope_args.push(cur.to_string());
                }
                k += 1;
            }

            let default_pair = scope_args
                .iter()
                .find_map(|sc| resolve_target_root_for_scope(&work_dir, sc))
                .unwrap_or_else(|| {
                    let root = crate::git::discover_workspace(&work_dir)
                        .map_or_else(|_| work_dir.clone(), |w| w.root);
                    (work_dir.clone(), root)
                });
            let mut ws_groups: Vec<(PathBuf, PathBuf, Vec<String>)> = Vec::new();
            if scope_args.is_empty() {
                ws_groups.push((default_pair.0, default_pair.1, Vec::new()));
            } else {
                for sc in &scope_args {
                    let (tgt, root) = resolve_target_root_for_scope(&work_dir, sc)
                        .unwrap_or_else(|| (default_pair.0.clone(), default_pair.1.clone()));
                    if let Some(grp) = ws_groups.iter_mut().find(|(_, r, _)| r == &root) {
                        grp.2.push(sc.clone());
                    } else {
                        ws_groups.push((tgt, root, vec![sc.clone()]));
                    }
                }
            }

            if ws_groups.len() <= 1 {
                let (target, _, grp_scopes) = ws_groups.pop().unwrap();
                let mut est_raw = 32_768usize;
                let mut bad_scope: Option<String> = None;
                let res = execute_with_recovery(&target, force_rebuild, |ws, idx| {
                    let plan = if grp_scopes.is_empty() {
                        OutlinePlan { whole_workspace: true, ..OutlinePlan::default() }
                    } else {
                        match resolve_outline_plan(&ws.root, idx, Some(&work_dir), &grp_scopes)? {
                            Ok(p) => p,
                            Err(missing) => {
                                bad_scope = Some(missing);
                                return Ok((String::new(), false));
                            }
                        }
                    };
                    let opts = OutlineOpts {
                        scope_rel: String::new(),
                        max_depth,
                        exported_only,
                        token_budget,
                        json,
                    };
                    let extra = OutlineExtra {
                        extra_scopes: &[],
                        no_tests,
                        lang_mask,
                        kind_mask,
                        limit,
                        no_sigs,
                    };
                    let (out, scoped_bytes) =
                        run_outline_with_plan(ws, idx, &opts, &extra, &plan, tty)?;
                    est_raw = scoped_bytes.clamp(1024, 131_072);
                    Ok((out, true))
                });
                if let Some(missing) = bad_scope {
                    maybe_record_cli_error_detail(CliErrCategory::Arg, "empty-scope");
                    eprintln!(
                        "zmap outline: path '{}' not found in workspace",
                        sys::sanitize_tty_str(&missing, io::stderr().is_terminal())
                    );
                    return 2;
                }
                finish_query(res, est_raw, true, t0, DirectCmd::Outline)
            } else {
                let per_budget = token_budget.map(|b| (b / ws_groups.len()).max(1));
                let mut total_scoped = 0usize;
                let mut merged = if json { String::from("{\"files\":[") } else { String::new() };
                let mut first_json_chunk = true;
                let mut last_opened: Option<OpenIndexResult> = None;
                for (grp_target, _, grp_scopes) in ws_groups {
                    let mut bad_scope: Option<String> = None;
                    let mut chunk_bytes = 0usize;
                    let res = execute_with_recovery(&grp_target, force_rebuild, |ws, idx| {
                        let plan = match resolve_outline_plan(
                            &ws.root,
                            idx,
                            Some(&work_dir),
                            &grp_scopes,
                        )? {
                            Ok(p) => p,
                            Err(missing) => {
                                bad_scope = Some(missing);
                                return Ok((String::new(), false));
                            }
                        };
                        let opts = OutlineOpts {
                            scope_rel: String::new(),
                            max_depth,
                            exported_only,
                            token_budget: per_budget,
                            json,
                        };
                        let extra = OutlineExtra {
                            extra_scopes: &[],
                            no_tests,
                            lang_mask,
                            kind_mask,
                            limit,
                            no_sigs,
                        };
                        let (raw_out, sb) =
                            run_outline_with_plan(ws, idx, &opts, &extra, &plan, tty)?;
                        chunk_bytes = sb;
                        Ok((prefix_multi_ws_outline(&ws.root, &raw_out, json), true))
                    });
                    if let Some(missing) = bad_scope {
                        maybe_record_cli_error_detail(CliErrCategory::Arg, "empty-scope");
                        eprintln!(
                            "zmap outline: path '{}' not found in workspace",
                            sys::sanitize_tty_str(&missing, io::stderr().is_terminal())
                        );
                        return 2;
                    }
                    match res {
                        Ok((opened, chunk_out, _)) => {
                            total_scoped = total_scoped.saturating_add(chunk_bytes);
                            if json {
                                let inner = chunk_out
                                    .trim()
                                    .strip_prefix("{\"files\":[")
                                    .and_then(|s| s.strip_suffix("]}"))
                                    .unwrap_or("");
                                if !inner.is_empty() {
                                    if !first_json_chunk {
                                        merged.push(',');
                                    }
                                    first_json_chunk = false;
                                    merged.push_str(inner);
                                }
                            } else if !chunk_out.is_empty() {
                                if !merged.is_empty() {
                                    merged.push('\n');
                                }
                                merged.push_str(&chunk_out);
                            }
                            last_opened = Some(opened);
                        }
                        Err(e) => return map_io_err(&e),
                    }
                }
                if json {
                    merged.push_str("]}\n");
                }
                let est_raw = total_scoped.clamp(1024, 131_072);
                finish_query(
                    Ok((last_opened.unwrap(), merged, true)),
                    est_raw,
                    true,
                    t0,
                    DirectCmd::Outline,
                )
            }
        }
        "def" | "defs" | "find" | "search" | "lookup" | "symbol" | "sym" | "locate" => {
            let mut pos_args: Vec<&str> = Vec::new();
            let mut no_tests = false;
            let mut exported_only = false;
            let mut ignore_case = false;
            let mut limit: Option<usize> = None;
            let mut token_budget: Option<usize> = None;
            let mut scope_opt: Option<String> = None;
            let mut file_opt: Option<String> = None;
            let (mut lang_mask, mut has_lang) = (u64::MAX, false);
            let (mut kind_mask, mut has_kind) = (u32::MAX, false);
            let (mut ign_b, mut ign_a) = (0u32, 0u32);
            let mut end_opts = false;
            let mut k = 0usize;
            while k < sub_args.len() {
                let s = sub_args[k].as_str();
                if !end_opts && s == "--" {
                    end_opts = true;
                    k += 1;
                    continue;
                }
                if !end_opts {
                    if let Some(res) = try_parse_limit_or_lang(
                        sub_args,
                        &mut k,
                        "def",
                        &mut limit,
                        &mut lang_mask,
                        &mut has_lang,
                    )
                    .or_else(|| {
                        try_parse_kind_or_type(
                            sub_args,
                            &mut k,
                            "def",
                            &mut kind_mask,
                            &mut has_kind,
                            &mut lang_mask,
                            &mut has_lang,
                        )
                    })
                    .or_else(|| try_parse_budget_opt(sub_args, &mut k, "def", &mut token_budget))
                    .or_else(|| {
                        try_parse_context_opt(sub_args, &mut k, "def", &mut ign_b, &mut ign_a)
                    })
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "def",
                            &["-s", "--scope"],
                            &["--scope="],
                            "scope name",
                            &mut scope_opt,
                        )
                    })
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "def",
                            &["-f", "--file", "--path"],
                            &["--file=", "--path="],
                            "file or directory path",
                            &mut file_opt,
                        )
                    }) {
                        if let Err(c) = res {
                            return c;
                        }
                        k += 1;
                        continue;
                    }
                    match s {
                        "--no-tests" => {
                            no_tests = true;
                            k += 1;
                            continue;
                        }
                        "--tests" | "--include-tests" => {
                            no_tests = false;
                            k += 1;
                            continue;
                        }
                        "-e" | "--exported" | "--public" => {
                            exported_only = true;
                            k += 1;
                            continue;
                        }
                        "-a" | "--all" => {
                            exported_only = false;
                            no_tests = false;
                            k += 1;
                            continue;
                        }
                        "-i" | "--ignore-case" | "--exact" | "--warm" | "--index" => {
                            if matches!(s, "-i" | "--ignore-case") {
                                ignore_case = true;
                            }
                            k += 1;
                            continue;
                        }
                        other if other.starts_with('-') => {
                            maybe_record_cli_error_detail(CliErrCategory::Flag, other);
                            eprintln!("zmap def: unknown option '{other}'");
                            return 2;
                        }
                        _ => {}
                    }
                }
                pos_args.push(s);
                k += 1;
            }
            if pos_args.is_empty() {
                maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                eprintln!("zmap def: missing <symbol> argument");
                return 2;
            }
            let (raw_syms, trailing_path, missing_dir) =
                split_trailing_path_arg(&work_dir, &pos_args);
            let mut target_dir = missing_dir.unwrap_or_else(|| work_dir.clone());
            let mut sub_file_filter: Option<String> = None;
            if let Some(tp) = trailing_path {
                let (td, sf) = resolve_target_and_subpath(&work_dir, tp);
                target_dir = td;
                sub_file_filter = sf;
            }
            if let Some(ref fp) = file_opt {
                let (td, sf) = resolve_target_and_subpath(&work_dir, fp);
                target_dir = td;
                sub_file_filter = sf;
            }
            let mut expanded_def_syms = Vec::with_capacity(raw_syms.len());
            for &s in raw_syms {
                expand_multi_sym_arg(s, &mut expanded_def_syms);
            }
            let owned_syms: Vec<String> = expanded_def_syms
                .iter()
                .map(|s| {
                    qualify_with_scope_and_file(s, scope_opt.as_deref(), sub_file_filter.as_deref())
                })
                .collect();
            if file_opt.is_none()
                && trailing_path.is_none()
                && let Some(d) =
                    owned_syms.first().and_then(|s| dir_from_abs_file_spec(&work_dir, s))
            {
                target_dir = d;
            }
            let syms_refs: Vec<&str> = owned_syms.iter().map(String::as_str).collect();
            let syms = syms_refs.as_slice();
            let qualified = syms.iter().any(|sym| {
                sym.contains("::") || sym.contains(':') || sym.contains('.') || sym.contains('/')
            });
            let est_raw = 16_384usize.saturating_mul(syms.len()).min(98_304);
            let res = execute_with_recovery(&target_dir, force_rebuild, |ws, idx| {
                let eval_one = |sym: &str,
                                as_json: bool|
                 -> Result<(String, bool), IndexCorruptError> {
                    let norm_sym =
                        crate::query::normalize_query_for_ws(&ws.root, idx, Some(&work_dir), sym);
                    let (s, ok) = run_def_filtered_budget(
                        idx,
                        &norm_sym,
                        no_tests,
                        exported_only,
                        lang_mask,
                        kind_mask,
                        ignore_case,
                        limit,
                        token_budget,
                        as_json,
                        tty,
                    )?;
                    if !ok
                        && kind_mask == u32::MAX
                        && token_budget != Some(0)
                        && let Some(fld_res) = try_find_enclosing_field_def(
                            ws,
                            idx,
                            &norm_sym,
                            no_tests,
                            lang_mask,
                            ignore_case,
                            as_json,
                            tty,
                        )?
                    {
                        return Ok(fld_res);
                    }
                    Ok((s, ok))
                };
                if syms.len() == 1 {
                    return eval_one(syms[0], json);
                }
                let mut any_found = false;
                if json {
                    let mut merged = String::from("{\"definitions\":[");
                    let mut first_elem = true;
                    for &sym in syms {
                        let (s, ok) = eval_one(sym, true)?;
                        any_found |= ok;
                        if let Some(inner) = s
                            .strip_prefix("{\"definitions\":[")
                            .and_then(|r| r.strip_suffix("]}\n"))
                            && !inner.is_empty()
                        {
                            if !first_elem {
                                merged.push(',');
                            }
                            merged.push_str(inner);
                            first_elem = false;
                        }
                    }
                    merged.push_str("]}\n");
                    Ok((merged, any_found))
                } else {
                    let mut combined = String::new();
                    for &sym in syms {
                        let (s, ok) = eval_one(sym, false)?;
                        any_found |= ok;
                        combined.push_str(&s);
                    }
                    Ok((combined, any_found))
                }
            });
            finish_query(res, est_raw, false, t0, DirectCmd::Def { qualified })
        }
        "refs" | "callers" | "who-calls" | "incoming" | "impls" | "implementations"
        | "subtypes" | "usages" | "references" | "uses" => {
            let mut pos_args: Vec<&str> = Vec::new();
            let mut callers_only = matches!(sub, "callers" | "who-calls" | "incoming");
            let mut impls_only = matches!(sub, "impls" | "implementations" | "subtypes");
            let mut no_tests = false;
            let mut ignore_case = false;
            let mut limit: Option<usize> = None;
            let mut token_budget: Option<usize> = None;
            let mut scope_opt: Option<String> = None;
            let mut file_opt: Option<String> = None;
            let (mut lang_mask, mut has_lang) = (u64::MAX, false);
            let (mut ign_kind, mut ign_has_kind) = (u32::MAX, false);
            let (mut ign_b, mut ign_a) = (0u32, 0u32);
            let mut end_opts = false;
            let mut k = 0usize;
            while k < sub_args.len() {
                let a = sub_args[k].as_str();
                if !end_opts && a == "--" {
                    end_opts = true;
                    k += 1;
                    continue;
                }
                if !end_opts {
                    if let Some(res) = try_parse_limit_or_lang(
                        sub_args,
                        &mut k,
                        "refs",
                        &mut limit,
                        &mut lang_mask,
                        &mut has_lang,
                    )
                    .or_else(|| {
                        try_parse_kind_or_type(
                            sub_args,
                            &mut k,
                            "refs",
                            &mut ign_kind,
                            &mut ign_has_kind,
                            &mut lang_mask,
                            &mut has_lang,
                        )
                    })
                    .or_else(|| try_parse_budget_opt(sub_args, &mut k, "refs", &mut token_budget))
                    .or_else(|| {
                        try_parse_context_opt(sub_args, &mut k, "refs", &mut ign_b, &mut ign_a)
                    })
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "refs",
                            &["-s", "--scope"],
                            &["--scope="],
                            "scope name",
                            &mut scope_opt,
                        )
                    })
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "refs",
                            &["-f", "--file", "--path"],
                            &["--file=", "--path="],
                            "file or directory path",
                            &mut file_opt,
                        )
                    }) {
                        if let Err(c) = res {
                            return c;
                        }
                        k += 1;
                        continue;
                    }
                    match a {
                        "--callers" | "-c" => {
                            callers_only = true;
                            k += 1;
                            continue;
                        }
                        "--impls" => {
                            impls_only = true;
                            k += 1;
                            continue;
                        }
                        "-i" | "--ignore-case" => {
                            ignore_case = true;
                            k += 1;
                            continue;
                        }
                        "--no-tests" => {
                            no_tests = true;
                            k += 1;
                            continue;
                        }
                        "--tests" | "--include-tests" | "-a" | "--all" => {
                            no_tests = false;
                            k += 1;
                            continue;
                        }
                        "--warm" | "--index" => {
                            k += 1;
                            continue;
                        }
                        other if other.starts_with('-') => {
                            maybe_record_cli_error_detail(CliErrCategory::Flag, other);
                            eprintln!("zmap refs: unknown option '{other}'");
                            return 2;
                        }
                        _ => {}
                    }
                }
                pos_args.push(a);
                k += 1;
            }
            if pos_args.is_empty() {
                maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                eprintln!("zmap refs: missing <symbol> argument");
                return 2;
            }
            let (raw_syms, trailing_path, missing_dir) =
                split_trailing_path_arg(&work_dir, &pos_args);
            let mut target_dir = missing_dir.unwrap_or_else(|| work_dir.clone());
            let mut site_filter: Option<String> = None;
            if let Some(tp) = trailing_path {
                let (td, sf) = resolve_target_and_subpath(&work_dir, tp);
                target_dir = td;
                site_filter = sf;
            }
            if let Some(ref fp) = file_opt {
                let (td, sf) = resolve_target_and_subpath(&work_dir, fp);
                target_dir = td;
                site_filter = sf;
            }
            let mut expanded_ref_syms = Vec::with_capacity(raw_syms.len());
            for &s in raw_syms {
                expand_multi_sym_arg(s, &mut expanded_ref_syms);
            }
            let owned_syms: Vec<String> = expanded_ref_syms
                .iter()
                .map(|s| qualify_with_scope_and_file(s, scope_opt.as_deref(), None))
                .collect();
            if file_opt.is_none()
                && trailing_path.is_none()
                && let Some(d) =
                    owned_syms.first().and_then(|s| dir_from_abs_file_spec(&work_dir, s))
            {
                target_dir = d;
            }
            let syms_refs: Vec<&str> = owned_syms.iter().map(String::as_str).collect();
            let syms = syms_refs.as_slice();
            let qualified = site_filter.is_some()
                || syms.iter().any(|sym| {
                    sym.contains("::")
                        || sym.contains(':')
                        || sym.contains('.')
                        || sym.contains('/')
                });
            let est_raw = 32_768usize.saturating_mul(syms.len()).min(131_072);
            let mut refs_sym_known = false;
            let res = execute_with_recovery(&target_dir, force_rebuild, |ws, idx| {
                refs_sym_known = false;
                if syms.len() == 1 {
                    let opts = RefsOpts {
                        symbol: crate::query::normalize_query_for_ws(
                            &ws.root,
                            idx,
                            Some(&work_dir),
                            syms[0],
                        ),
                        callers_only,
                        impls_only,
                        no_tests,
                        json,
                    };
                    let (s, ok, kn) = run_refs_with_site_filter_budget_ws(
                        Some(ws),
                        idx,
                        &opts,
                        site_filter.as_deref(),
                        lang_mask,
                        ignore_case,
                        limit,
                        token_budget,
                        tty,
                    )?;
                    refs_sym_known = kn;
                    return Ok((s, ok));
                }
                let mut any_found = false;
                if json {
                    let mut merged = String::from("{\"results\":[");
                    for (i, &sym) in syms.iter().enumerate() {
                        if i > 0 {
                            merged.push(',');
                        }
                        let opts = RefsOpts {
                            symbol: crate::query::normalize_query_for_ws(
                                &ws.root,
                                idx,
                                Some(&work_dir),
                                sym,
                            ),
                            callers_only,
                            impls_only,
                            no_tests,
                            json: true,
                        };
                        let (s, ok, kn) = run_refs_with_site_filter_budget_ws(
                            Some(ws),
                            idx,
                            &opts,
                            site_filter.as_deref(),
                            lang_mask,
                            ignore_case,
                            limit,
                            token_budget,
                            tty,
                        )?;
                        refs_sym_known |= kn;
                        any_found |= ok;
                        merged.push_str(s.trim_end());
                    }
                    merged.push_str("]}\n");
                    Ok((merged, any_found))
                } else {
                    let mut combined = String::new();
                    for &sym in syms {
                        let opts = RefsOpts {
                            symbol: crate::query::normalize_query_for_ws(
                                &ws.root,
                                idx,
                                Some(&work_dir),
                                sym,
                            ),
                            callers_only,
                            impls_only,
                            no_tests,
                            json: false,
                        };
                        let (s, ok, kn) = run_refs_with_site_filter_budget_ws(
                            Some(ws),
                            idx,
                            &opts,
                            site_filter.as_deref(),
                            lang_mask,
                            ignore_case,
                            limit,
                            token_budget,
                            tty,
                        )?;
                        refs_sym_known |= kn;
                        if !s.is_empty() {
                            if !combined.is_empty() {
                                combined.push('\n');
                            }
                            combined.push_str("=== ");
                            combined.push_str(&sys::sanitize_tty_str(sym, tty));
                            combined.push_str(" ===\n");
                            combined.push_str(&s);
                        }
                        any_found |= ok;
                    }
                    Ok((combined, any_found))
                }
            });
            finish_query(
                res,
                est_raw,
                false,
                t0,
                DirectCmd::Refs { qualified, sym_known: refs_sym_known },
            )
        }
        "impact" | "blast" | "deps" | "dependents" => {
            let mut target: Option<String> = None;
            let mut extra_path: Option<PathBuf> = None;
            let mut file_opt: Option<String> = None;
            let mut scope_opt: Option<String> = None;
            let mut git_diff = false;
            let mut max_depth_opt: Option<usize> = None;
            let mut token_budget: Option<usize> = None;
            let mut ign_limit: Option<usize> = None;
            let (mut ign_lang, mut ign_has_lang) = (u64::MAX, false);
            let (mut ign_b, mut ign_a) = (0u32, 0u32);
            let mut end_opts = false;
            let mut k = 0usize;
            while k < sub_args.len() {
                let cur = sub_args[k].as_str();
                if !end_opts && cur == "--" {
                    end_opts = true;
                    k += 1;
                    continue;
                }
                if !end_opts {
                    if let Some(res) = try_parse_limit_or_lang(
                        sub_args,
                        &mut k,
                        "impact",
                        &mut ign_limit,
                        &mut ign_lang,
                        &mut ign_has_lang,
                    )
                    .or_else(|| try_parse_depth_opt(sub_args, &mut k, "impact", &mut max_depth_opt))
                    .or_else(|| try_parse_budget_opt(sub_args, &mut k, "impact", &mut token_budget))
                    .or_else(|| {
                        try_parse_context_opt(sub_args, &mut k, "impact", &mut ign_b, &mut ign_a)
                    })
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "impact",
                            &["-f", "--file", "--path"],
                            &["--file=", "--path="],
                            "file or directory path",
                            &mut file_opt,
                        )
                    })
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "impact",
                            &["-s", "--scope"],
                            &["--scope="],
                            "scope name",
                            &mut scope_opt,
                        )
                    }) {
                        if let Err(c) = res {
                            return c;
                        }
                        k += 1;
                        continue;
                    }
                    match cur {
                        "--git-diff" | "--diff" | "--dirty" | "--uncommitted" => {
                            git_diff = true;
                            k += 1;
                            continue;
                        }
                        "--no-tests" | "--tests" | "--include-tests" | "-i" | "--ignore-case"
                        | "-a" | "--all" | "--warm" | "--index" => {
                            k += 1;
                            continue;
                        }
                        other if other.starts_with('-') => {
                            maybe_record_cli_error_detail(CliErrCategory::Flag, other);
                            eprintln!("zmap impact: unknown option '{other}'");
                            return 2;
                        }
                        _ => {}
                    }
                }
                if git_diff
                    && target.is_none()
                    && (Path::new(cur).is_dir() || work_dir.join(cur).is_dir())
                {
                    extra_path = Some(PathBuf::from(cur));
                } else if target.is_none() {
                    target = Some(cur.to_string());
                } else if extra_path.is_none() {
                    extra_path = Some(PathBuf::from(cur));
                }
                k += 1;
            }
            let max_depth = max_depth_opt.unwrap_or(4);
            let mut target_dir = work_dir.clone();
            let mut sub_filter: Option<String> = None;
            if let Some(ref ep) = extra_path {
                let ep_str = ep.to_string_lossy();
                let cand = if ep.is_absolute() { ep.clone() } else { work_dir.join(ep) };
                if !cand.exists() {
                    target_dir = cand;
                } else {
                    let (td, sf) = resolve_target_and_subpath(&work_dir, &ep_str);
                    target_dir = td;
                    sub_filter = sf;
                }
            }
            if let Some(ref fp) = file_opt {
                if git_diff
                    && target.is_none()
                    && (Path::new(fp).is_dir() || work_dir.join(fp).is_dir())
                {
                    target_dir = resolve_target_and_subpath(&work_dir, fp).0;
                } else if target.is_none() {
                    target = Some(fp.clone());
                } else {
                    let (td, sf) = resolve_target_and_subpath(&work_dir, fp);
                    target_dir = td;
                    sub_filter = sf;
                }
            }
            if let Some(t) = target.take() {
                target = Some(qualify_with_scope_and_file(
                    &t,
                    scope_opt.as_deref(),
                    sub_filter.as_deref(),
                ));
            }
            if target.is_none() && !git_diff {
                maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                eprintln!("zmap impact: provide <symbol_or_file> or --git-diff");
                return 2;
            }
            if extra_path.is_none()
                && file_opt.is_none()
                && let Some(ref tgt) = target
            {
                if Path::new(tgt).exists() || work_dir.join(tgt).exists() {
                    target_dir = resolve_target_and_subpath(&work_dir, tgt).0;
                } else if let Some(d) = dir_from_abs_file_spec(&work_dir, tgt) {
                    target_dir = d;
                }
            }
            let opts = ImpactOpts { target, git_diff, max_depth, json };
            let res = execute_with_recovery(&target_dir, force_rebuild, |ws, idx| {
                run_impact_in_dir_budget(ws, idx, &opts, Some(&work_dir), token_budget, tty)
            });
            finish_query(res, 49_152, false, t0, DirectCmd::Impact)
        }
        "slice" | "show" | "view" | "read" | "body" | "snippet" | "extract" | "inspect" => {
            let mut pos_args: Vec<&str> = Vec::new();
            let (mut pad_before, mut pad_after) = (0u32, 0u32);
            let mut scope_opt: Option<String> = None;
            let mut file_opt: Option<String> = None;
            let mut lines_opt: Option<String> = None;
            let mut ign_limit: Option<usize> = None;
            let mut token_budget: Option<usize> = None;
            let (mut ign_lang, mut ign_has_lang) = (u64::MAX, false);
            let mut end_opts = false;
            let mut k = 0usize;
            while k < sub_args.len() {
                let s = sub_args[k].as_str();
                if !end_opts && s == "--" {
                    end_opts = true;
                    k += 1;
                    continue;
                }
                if !end_opts {
                    if let Some(res) = try_parse_context_opt(
                        sub_args,
                        &mut k,
                        "slice",
                        &mut pad_before,
                        &mut pad_after,
                    )
                    .or_else(|| {
                        try_parse_limit_or_lang(
                            sub_args,
                            &mut k,
                            "slice",
                            &mut ign_limit,
                            &mut ign_lang,
                            &mut ign_has_lang,
                        )
                    })
                    .or_else(|| try_parse_budget_opt(sub_args, &mut k, "slice", &mut token_budget))
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "slice",
                            &["-s", "--scope"],
                            &["--scope="],
                            "scope name",
                            &mut scope_opt,
                        )
                    })
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "slice",
                            &["-f", "--file", "--path"],
                            &["--file=", "--path="],
                            "file path",
                            &mut file_opt,
                        )
                    })
                    .or_else(|| {
                        try_parse_str_flag(
                            sub_args,
                            &mut k,
                            "slice",
                            &["-L", "--lines", "--line", "--range"],
                            &["--lines=", "--line=", "--range="],
                            "line or range",
                            &mut lines_opt,
                        )
                    }) {
                        if let Err(c) = res {
                            return c;
                        }
                        k += 1;
                        continue;
                    }
                    if matches!(
                        s,
                        "--no-tests"
                            | "--tests"
                            | "-i"
                            | "--ignore-case"
                            | "-a"
                            | "--all"
                            | "--warm"
                            | "--index"
                    ) {
                        k += 1;
                        continue;
                    }
                    if s.starts_with('-') {
                        maybe_record_cli_error_detail(CliErrCategory::Flag, s);
                        eprintln!("zmap slice: unknown option '{s}'");
                        return 2;
                    }
                }
                pos_args.push(s);
                k += 1;
            }
            if pos_args.is_empty() && file_opt.is_none() {
                maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                eprintln!("zmap slice: missing <symbol | file:symbol | file:start-end> argument");
                return 2;
            }
            // Support space-separated `zmap slice <file> <symbol_or_lines>` and
            // `zmap slice <file> <start_line> <end_line>` without disturbing multi-symbol or
            // multi-file invocations.
            let combined_space_spec: Option<String> = if file_opt.is_none()
                && lines_opt.is_none()
                && !pos_args[0].contains(':')
                && !pos_args[0].contains('#')
                && (work_dir.join(pos_args[0]).is_file()
                    || crate::model::Lang::from_path_bytes(pos_args[0].as_bytes()).is_some())
            {
                if pos_args.len() == 3
                    && pos_args[1].trim_start_matches(['L', 'l']).parse::<u32>().is_ok()
                    && pos_args[2].trim_start_matches(['L', 'l']).parse::<u32>().is_ok()
                {
                    Some(format!("{}:{}-{}", pos_args[0], pos_args[1], pos_args[2]))
                } else if pos_args.len() == 2
                    && !pos_args[1].contains('/')
                    && !pos_args[1].contains('\\')
                    && !work_dir.join(pos_args[1]).exists()
                    && crate::model::Lang::from_path_bytes(pos_args[1].as_bytes()).is_none()
                    && !parse_slice_spec(pos_args[1])
                        .is_some_and(|(fp, _)| looks_like_file_path(fp) || fp.contains('.'))
                {
                    Some(format!("{}:{}", pos_args[0], pos_args[1]))
                } else {
                    None
                }
            } else {
                None
            };
            let single_combined_arr: [&str; 1];
            let (raw_specs, trailing_path, missing_dir): (&[&str], Option<&str>, Option<PathBuf>) =
                if let Some(ref cs) = combined_space_spec {
                    single_combined_arr = [cs.as_str()];
                    (&single_combined_arr[..], None, None)
                } else {
                    split_trailing_path_arg(&work_dir, &pos_args)
                };
            let mut target_dir = missing_dir.unwrap_or_else(|| work_dir.clone());
            let mut sub_file_filter: Option<String> = None;
            if let Some(tp) = trailing_path {
                let (td, sf) = resolve_target_and_subpath(&work_dir, tp);
                target_dir = td;
                sub_file_filter = sf;
            }
            if let Some(ref fp) = file_opt
                && !raw_specs.is_empty()
            {
                let (td, sf) = resolve_target_and_subpath(&work_dir, fp);
                target_dir = td;
                sub_file_filter = sf;
            }
            let owned_specs: Vec<String> = if raw_specs.is_empty() {
                let fp = file_opt.as_deref().unwrap_or("");
                if !fp.is_empty() {
                    target_dir = resolve_target_and_subpath(&work_dir, fp).0;
                }
                if let Some(ref rng) = lines_opt {
                    vec![format!("{fp}:{rng}")]
                } else {
                    vec![fp.to_string()]
                }
            } else {
                let mut out_specs = Vec::with_capacity(raw_specs.len());
                for &sp in raw_specs {
                    let base = if let Some(ref rng) = lines_opt
                        && !sp.contains(':')
                        && !sp.contains('#')
                    {
                        format!("{sp}:{rng}")
                    } else {
                        qualify_with_scope_and_file(
                            sp,
                            scope_opt.as_deref(),
                            sub_file_filter.as_deref(),
                        )
                    };
                    let qualified = if let Some(sc) = scope_opt.as_deref().filter(|s| !s.is_empty())
                        && let Some((fpart, sympart)) = crate::query::parse_slice_spec(&base)
                        && !sympart.contains('.')
                        && !sympart.contains("::")
                        && !sympart.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                    {
                        format!("{fpart}:{sc}.{sympart}")
                    } else {
                        base
                    };
                    if !qualified.ends_with(')')
                        && let Some((fpart, sympart)) = crate::query::parse_slice_spec(&qualified)
                        && sympart.contains([',', '|'])
                        && !sympart.contains(['(', ')', '<', '>'])
                    {
                        for part in
                            sympart.split([',', '|']).map(str::trim).filter(|s| !s.is_empty())
                        {
                            out_specs.push(format!("{fpart}:{part}"));
                        }
                    } else {
                        out_specs.push(qualified);
                    }
                }
                out_specs
            };
            let specs_refs: Vec<&str> = owned_specs.iter().map(String::as_str).collect();
            let specs = specs_refs.as_slice();
            if specs.is_empty() {
                maybe_record_cli_error_detail(CliErrCategory::Arg, "missing-arg");
                eprintln!("zmap slice: empty selector in slice specification");
                return 2;
            }
            if trailing_path.is_none() && file_opt.is_none() {
                if let Some(d) = dir_from_abs_file_spec(&work_dir, specs[0]) {
                    target_dir = d;
                } else if Path::new(specs[0]).exists() || work_dir.join(specs[0]).exists() {
                    target_dir = resolve_target_and_subpath(&work_dir, specs[0]).0;
                }
            }
            let est_raw = 24_576usize.saturating_mul(specs.len()).min(131_072);
            let mut slice_miss_kind: Option<crate::stats::SliceMissKind> = None;
            let res = execute_with_recovery(&target_dir, force_rebuild, |ws, idx| {
                slice_miss_kind = None;
                if specs.len() == 1 {
                    let (s, ok, mk) = run_slice_in_dir_budget_with_miss(
                        ws,
                        idx,
                        specs[0],
                        Some(&work_dir),
                        pad_before,
                        pad_after,
                        token_budget,
                        json,
                        tty,
                    )?;
                    slice_miss_kind = mk;
                    return Ok((s, ok));
                }
                let mut any_found = false;
                if json {
                    let mut merged = String::from("{\"slices\":[");
                    for (i, &sp) in specs.iter().enumerate() {
                        if i > 0 {
                            merged.push(',');
                        }
                        let (s, ok, mk) = run_slice_in_dir_budget_with_miss(
                            ws,
                            idx,
                            sp,
                            Some(&work_dir),
                            pad_before,
                            pad_after,
                            token_budget,
                            true,
                            tty,
                        )?;
                        if mk.is_some() && slice_miss_kind.is_none() {
                            slice_miss_kind = mk;
                        }
                        any_found |= ok;
                        merged.push_str(s.trim_end());
                    }
                    merged.push_str("]}\n");
                    Ok((merged, any_found))
                } else {
                    let mut combined = String::new();
                    for &sp in specs {
                        let (s, ok, mk) = run_slice_in_dir_budget_with_miss(
                            ws,
                            idx,
                            sp,
                            Some(&work_dir),
                            pad_before,
                            pad_after,
                            token_budget,
                            false,
                            tty,
                        )?;
                        if mk.is_some() && slice_miss_kind.is_none() {
                            slice_miss_kind = mk;
                        }
                        if ok && !s.is_empty() {
                            if !combined.is_empty() && !combined.ends_with("\n\n") {
                                combined.push('\n');
                            }
                            combined.push_str(&s);
                            any_found = true;
                        }
                    }
                    Ok((combined, any_found))
                }
            });
            finish_query(res, est_raw, false, t0, DirectCmd::Slice { miss: slice_miss_kind })
        }
        "files" | "ls" | "list-files" => {
            let mut scope_args: Vec<String> = Vec::new();
            let mut no_tests = false;
            let mut ignore_case = false;
            let mut limit: Option<usize> = None;
            let mut token_budget: Option<usize> = None;
            let (mut lang_mask, mut has_lang) = (u64::MAX, false);
            let (mut ign_kind, mut ign_has_kind) = (u32::MAX, false);
            let mut end_opts = false;
            let mut k = 0usize;
            while k < sub_args.len() {
                let cur = sub_args[k].as_str();
                if !end_opts && cur == "--" {
                    end_opts = true;
                    k += 1;
                    continue;
                }
                if !end_opts {
                    if let Some(res) = try_parse_limit_or_lang(
                        sub_args,
                        &mut k,
                        "files",
                        &mut limit,
                        &mut lang_mask,
                        &mut has_lang,
                    )
                    .or_else(|| {
                        try_parse_kind_or_type(
                            sub_args,
                            &mut k,
                            "files",
                            &mut ign_kind,
                            &mut ign_has_kind,
                            &mut lang_mask,
                            &mut has_lang,
                        )
                    })
                    .or_else(|| try_parse_budget_opt(sub_args, &mut k, "files", &mut token_budget))
                    {
                        if let Err(c) = res {
                            return c;
                        }
                        k += 1;
                        continue;
                    }
                    match cur {
                        "--no-tests" => no_tests = true,
                        "--tests" | "--include-tests" | "-a" | "--all" => no_tests = false,
                        "-i" | "--ignore-case" => ignore_case = true,
                        "--warm" | "--index" => {}
                        other if other.starts_with('-') => {
                            maybe_record_cli_error_detail(CliErrCategory::Flag, other);
                            eprintln!("zmap files: unknown option '{other}'");
                            return 2;
                        }
                        path_s => scope_args.push(path_s.to_string()),
                    }
                } else {
                    scope_args.push(cur.to_string());
                }
                k += 1;
            }
            let target = if let Some(first_sc) = scope_args.first()
                && (Path::new(first_sc).exists() || work_dir.join(first_sc).exists())
            {
                resolve_target_and_subpath(&work_dir, first_sc).0
            } else {
                work_dir.clone()
            };
            let mut est_raw = 32_768usize;
            let res = execute_with_recovery(&target, force_rebuild, |ws, idx| {
                let (out, scoped_bytes) = run_files(
                    ws,
                    idx,
                    Some(&work_dir),
                    &scope_args,
                    no_tests,
                    lang_mask,
                    ignore_case,
                    limit,
                    token_budget,
                    json,
                    tty,
                )?;
                est_raw = scoped_bytes.clamp(1024, 131_072);
                Ok((out, true))
            });
            finish_query(res, est_raw, true, t0, DirectCmd::Files)
        }
        "index" | "build" | "warm" => {
            let target = sub_args
                .iter()
                .find(|a| !a.starts_with('-'))
                .map_or_else(|| work_dir.clone(), |p| resolve_target_and_subpath(&work_dir, p).0);
            let rebuild_now = force_rebuild || sub == "build";
            match open_or_build_index(&target, rebuild_now) {
                Ok(opened) => {
                    let us = t0.elapsed().as_micros() as u64;
                    if json {
                        write_stdout(&format!(
                            "{{\"workspace\":\"{}\",\"files\":{},\"symbols\":{},\"refs\":{},\"rebuilt\":{},\"elapsed_us\":{us}}}\n",
                            sys::json_escape(&opened.ws.root.to_string_lossy()),
                            opened.index.file_count(),
                            opened.index.sym_count(),
                            opened.index.ref_count(),
                            opened.rebuilt
                        ))
                    } else {
                        write_stdout(&format!(
                            "Indexed {} ({} files, {} symbols, {} refs, {}) in {:.2} ms\n",
                            sys::sanitize_tty_str(&opened.ws.root.to_string_lossy(), tty),
                            opened.index.file_count(),
                            opened.index.sym_count(),
                            opened.index.ref_count(),
                            if opened.rebuilt { "rebuilt" } else { "warm" },
                            (us as f64) / 1000.0
                        ))
                    }
                }
                Err(e) => map_io_err(&e),
            }
        }
        unknown => {
            if unknown.starts_with('-') {
                maybe_record_cli_error_detail(CliErrCategory::Flag, unknown);
            } else {
                maybe_record_cli_error_detail(CliErrCategory::Subcmd, "unknown-subcmd");
            }
            eprintln!(
                "zmap: unknown subcommand '{unknown}' (try `zmap outline`, `zmap def <sym>`, `zmap refs <sym>`, `zmap slice <spec>`, or `zmap --help`)"
            );
            2
        }
    }
}

fn is_implicit_outline_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-d" | "--depth"
            | "--max-depth"
            | "--maxdepth"
            | "-b"
            | "--budget"
            | "--tokens"
            | "--max-tokens"
            | "--token-budget"
            | "-e"
            | "--exported"
            | "--public"
            | "-a"
            | "--all"
            | "--no-tests"
            | "--tests"
            | "--include-tests"
            | "--no-sigs"
            | "--names-only"
            | "-s"
            | "--signatures"
            | "-l"
            | "--lang"
            | "--language"
            | "-k"
            | "--kind"
            | "-t"
            | "--type"
            | "-n"
            | "--limit"
            | "--max-count"
            | "--max"
            | "--top"
            | "--head"
            | "-f"
            | "--file"
            | "--path"
    ) || arg.starts_with("--depth=")
        || arg.starts_with("--max-depth=")
        || arg.starts_with("--maxdepth=")
        || arg.starts_with("--budget=")
        || arg.starts_with("--tokens=")
        || arg.starts_with("--max-tokens=")
        || arg.starts_with("--token-budget=")
        || arg.starts_with("--lang=")
        || arg.starts_with("--language=")
        || arg.starts_with("--kind=")
        || arg.starts_with("--type=")
        || arg.starts_with("--limit=")
        || arg.starts_with("--max-count=")
        || arg.starts_with("--max=")
        || arg.starts_with("--top=")
        || arg.starts_with("--head=")
        || arg.starts_with("--file=")
        || arg.starts_with("--path=")
        || ((arg.starts_with("-d") || arg.starts_with("-b") || arg.starts_with("-n"))
            && arg.len() > 2
            && arg.as_bytes()[2..].iter().all(u8::is_ascii_digit))
}
