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
        ImpactOpts, OutlineOpts, RefsOpts, run_def, run_impact_in_dir, run_outline, run_refs,
        run_slice_in_dir,
    },
    self_update::{maybe_spawn_background_autoupdate, run_autoupdate_cli, run_update_cli},
    shim::run_shim,
    stats::{
        TelemetryKind, clear_stats, format_ledger_json, load_ledger, maybe_record_cli_error,
        maybe_record_query, set_telemetry,
    },
    sys,
    tools::{run_audit_agents, run_bench, run_doctor, run_unwire_agents, run_verify},
    wrapper::ShimKind,
};

const HELP_TEXT: &str = "\
zmap — Sub-5ms structural codebase map, call-graph refs, blast-radius impact & ctags shim

USAGE:
  zmap outline [path] [--depth N] [--exported] [--budget <tokens>] [--json]
  zmap def <symbol>... [--json]
  zmap refs <symbol> [--callers] [--impls] [--no-tests] [--json]
  zmap impact [<symbol_or_file>] [--git-diff] [--depth N] [--json]
  zmap slice <file:symbol_or_line>... [--json]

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
    Def { qualified: bool },
    Refs { qualified: bool },
    Impact,
    Slice,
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
                DirectCmd::Def { qualified } => TelemetryKind::Def { found, qualified },
                DirectCmd::Refs { qualified } => TelemetryKind::Refs { found, qualified },
                DirectCmd::Impact => TelemetryKind::Impact { found },
                DirectCmd::Slice => TelemetryKind::Slice { found },
            };
            maybe_record_query(
                &opened.cache_dir,
                opened.rebuilt,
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

fn parse_depth_opt(sub_args: &[String], k: &mut usize, cmd: &str) -> Result<usize, i32> {
    let cur = sub_args[*k].as_str();
    let val_s = if let Some(eq) = cur.strip_prefix("--depth=") {
        eq
    } else {
        *k += 1;
        let Some(v) = sub_args.get(*k) else {
            eprintln!("zmap {cmd}: --depth requires an integer");
            return Err(2);
        };
        v.as_str()
    };
    val_s.parse::<usize>().map(|n| n.max(1)).map_err(|_| {
        eprintln!("zmap {cmd}: --depth requires a non-negative integer");
        2
    })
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
            "-h" | "--help" | "help" if rem.is_empty() && !update_cmd => {
                return write_stdout(HELP_TEXT);
            }
            "-V" | "--version" if rem.is_empty() && !update_cmd => {
                return write_stdout(&format!("zmap {}\n", env!("CARGO_PKG_VERSION")));
            }
            "-C" | "--cwd" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    eprintln!("zmap: {a} requires a directory");
                    return 2;
                };
                cwd = Some(PathBuf::from(v));
            }
            "--home" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    eprintln!("zmap: --home requires a directory");
                    return 2;
                };
                agent_home = Some(PathBuf::from(v));
            }
            "--json" => json = true,
            "--rebuild" => force_rebuild = true,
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
            "--telemetry" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    eprintln!("zmap: --telemetry requires on, off, or status");
                    return 2;
                };
                telemetry_arg = Some(v.clone());
            }
            "--cache" => {
                i += 1;
                let Some(v) = raw.get(i) else {
                    eprintln!("zmap: --cache requires status, prune, or clear");
                    return 2;
                };
                cache_arg = Some(v.clone());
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
        return write_stdout(&format!(
            "ZenMap Local Stats (telemetry: {}):\n  Queries      : {} ({} direct, {} wrapper; {} warm, {} cold builds, {} worktree pool hits)\n  Direct mix   : outline={}, def={} (miss={}), refs={} (miss={}), impact={} (miss={}), slice={} (miss={}), cli_err={}, qual_miss={}\n  Wrapper mix  : ast-grep fast={} (idx={}, zrg={}, empty={}, <=2f={}), ast-grep passthrough={} (subcmd={}, rw/cfg={}, $={}, >cap={}, no_anc={}, flag={}), ctags={} (fb={}), readtags={}\n  Tokens saved : ~{} est. tokens ({} emitted)\n  Total time   : {:.2} ms (direct {:.2} ms, wrapper {:.2} ms, cold {:.2} ms, max {:.2} ms)\n",
            if l.telemetry_enabled { "on" } else { "off" },
            l.total_queries,
            direct_q,
            l.shim_queries,
            l.warm_hits,
            l.cold_builds,
            l.worktree_pool_hits,
            l.cmd_outline,
            l.cmd_def,
            l.miss_def,
            l.cmd_refs,
            l.miss_refs,
            l.cmd_impact,
            l.miss_impact,
            l.cmd_slice,
            l.miss_slice,
            l.cli_errors,
            l.miss_qualified,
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

    let sub = rem[0].as_str();
    let sub_args = &rem[1..];
    if sub_args.iter().any(|a| a == "-h" || a == "--help") {
        return write_stdout(HELP_TEXT);
    }
    let tty = io::stdout().is_terminal();
    let t0 = Instant::now();

    match sub {
        "outline" => {
            let mut scope_arg: Option<String> = None;
            let mut max_depth: Option<usize> = None;
            let mut exported_only = false;
            let mut token_budget: Option<usize> = None;
            let mut k = 0usize;
            while k < sub_args.len() {
                match sub_args[k].as_str() {
                    "--exported" | "-e" => exported_only = true,
                    "--depth" | "-d" => match parse_depth_opt(sub_args, &mut k, "outline") {
                        Ok(n) => max_depth = Some(n),
                        Err(c) => return c,
                    },
                    s if s.starts_with("--depth=") => {
                        match parse_depth_opt(sub_args, &mut k, "outline") {
                            Ok(n) => max_depth = Some(n),
                            Err(c) => return c,
                        }
                    }
                    "--budget" | "-b" => {
                        k += 1;
                        let Some(Ok(n)) = sub_args.get(k).map(|v| v.parse::<usize>()) else {
                            eprintln!("zmap outline: --budget requires a token count");
                            return 2;
                        };
                        token_budget = Some(n);
                    }
                    s if s.starts_with("--budget=") => {
                        let Ok(n) = s["--budget=".len()..].parse::<usize>() else {
                            eprintln!("zmap outline: --budget requires a token count");
                            return 2;
                        };
                        token_budget = Some(n);
                    }
                    other if other.starts_with('-') => {
                        maybe_record_cli_error();
                        eprintln!("zmap outline: unknown option '{other}'");
                        return 2;
                    }
                    path_s => scope_arg = Some(path_s.to_string()),
                }
                k += 1;
            }

            let target = scope_arg.as_ref().map_or_else(|| work_dir.clone(), |p| work_dir.join(p));
            let mut est_raw = 32_768usize;
            let res = execute_with_recovery(&target, force_rebuild, |ws, idx| {
                let scope_rel = std::fs::canonicalize(&target)
                    .ok()
                    .and_then(|c| {
                        c.strip_prefix(&ws.root)
                            .ok()
                            .map(|r| r.to_string_lossy().replace('\\', "/"))
                    })
                    .unwrap_or_default();
                let scoped_bytes: usize = idx
                    .all_files()
                    .map(|files| {
                        files
                            .iter()
                            .filter(|df| {
                                scope_rel.is_empty()
                                    || idx.str_span(df.path).is_ok_and(|rp| {
                                        rp == scope_rel
                                            || (rp.starts_with(&scope_rel)
                                                && rp.as_bytes().get(scope_rel.len())
                                                    == Some(&b'/'))
                                    })
                            })
                            .map(|df| df.size as usize)
                            .fold(0usize, usize::saturating_add)
                    })
                    .unwrap_or(32_768);
                est_raw = scoped_bytes.clamp(1024, 131_072);
                let opts = OutlineOpts { scope_rel, max_depth, exported_only, token_budget, json };
                run_outline(ws, idx, &opts, tty).map(|s| (s, true))
            });
            finish_query(res, est_raw, true, t0, DirectCmd::Outline)
        }
        "def" => {
            let mut pos_args: Vec<&str> = Vec::new();
            for s in sub_args {
                if s.starts_with('-') {
                    maybe_record_cli_error();
                    eprintln!("zmap def: unknown option '{s}'");
                    return 2;
                }
                pos_args.push(s.as_str());
            }
            if pos_args.is_empty() {
                maybe_record_cli_error();
                eprintln!("zmap def: missing <symbol> argument");
                return 2;
            }
            let (syms, target_dir): (&[&str], PathBuf) = if pos_args.len() >= 2
                && let Some(&last) = pos_args.last()
                && (work_dir.join(last).is_dir()
                    || (pos_args.len() == 2
                        && (last.contains('/') || last.contains('\\') || last.starts_with('.'))))
            {
                (&pos_args[..pos_args.len() - 1], work_dir.join(last))
            } else {
                (&pos_args[..], work_dir)
            };
            let qualified =
                syms.iter().any(|sym| sym.contains("::") || sym.contains('.') || sym.contains('/'));
            let est_raw = 16_384usize.saturating_mul(syms.len()).min(98_304);
            let res = execute_with_recovery(&target_dir, force_rebuild, |_ws, idx| {
                if syms.len() == 1 {
                    return run_def(idx, syms[0], json, tty);
                }
                let mut any_found = false;
                if json {
                    let mut merged = String::from("{\"definitions\":[");
                    let mut first_elem = true;
                    for &sym in syms {
                        let (s, ok) = run_def(idx, sym, true, tty)?;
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
                        let (s, ok) = run_def(idx, sym, false, tty)?;
                        any_found |= ok;
                        combined.push_str(&s);
                    }
                    Ok((combined, any_found))
                }
            });
            finish_query(res, est_raw, false, t0, DirectCmd::Def { qualified })
        }
        "refs" => {
            let mut symbol: Option<String> = None;
            let mut extra_path: Option<PathBuf> = None;
            let (mut callers_only, mut impls_only, mut no_tests) = (false, false, false);
            for a in sub_args {
                match a.as_str() {
                    "--callers" | "-c" => callers_only = true,
                    "--impls" | "-i" => impls_only = true,
                    "--no-tests" => no_tests = true,
                    other if other.starts_with('-') => {
                        maybe_record_cli_error();
                        eprintln!("zmap refs: unknown option '{other}'");
                        return 2;
                    }
                    s if symbol.is_none() => symbol = Some(s.to_string()),
                    s if extra_path.is_none() => extra_path = Some(work_dir.join(s)),
                    _ => {}
                }
            }
            let Some(symbol) = symbol else {
                maybe_record_cli_error();
                eprintln!("zmap refs: missing <symbol> argument");
                return 2;
            };
            let qualified = symbol.contains("::") || symbol.contains('.') || symbol.contains('/');
            let target_dir = extra_path.unwrap_or(work_dir);
            let opts = RefsOpts { symbol, callers_only, impls_only, no_tests, json };
            let res = execute_with_recovery(&target_dir, force_rebuild, |_ws, idx| {
                run_refs(idx, &opts, tty)
            });
            finish_query(res, 32_768, false, t0, DirectCmd::Refs { qualified })
        }
        "impact" => {
            let mut target: Option<String> = None;
            let mut extra_path: Option<PathBuf> = None;
            let mut git_diff = false;
            let mut max_depth = 4usize;
            let mut k = 0usize;
            while k < sub_args.len() {
                match sub_args[k].as_str() {
                    "--git-diff" => git_diff = true,
                    "--depth" | "-d" => match parse_depth_opt(sub_args, &mut k, "impact") {
                        Ok(n) => max_depth = n,
                        Err(c) => return c,
                    },
                    s if s.starts_with("--depth=") => {
                        match parse_depth_opt(sub_args, &mut k, "impact") {
                            Ok(n) => max_depth = n,
                            Err(c) => return c,
                        }
                    }
                    other if other.starts_with('-') => {
                        maybe_record_cli_error();
                        eprintln!("zmap impact: unknown option '{other}'");
                        return 2;
                    }
                    s => {
                        if git_diff && target.is_none() && work_dir.join(s).is_dir() {
                            extra_path = Some(work_dir.join(s));
                        } else if target.is_none() {
                            target = Some(s.to_string());
                        } else if extra_path.is_none() {
                            extra_path = Some(work_dir.join(s));
                        }
                    }
                }
                k += 1;
            }
            if target.is_none() && !git_diff {
                maybe_record_cli_error();
                eprintln!("zmap impact: provide <symbol_or_file> or --git-diff");
                return 2;
            }
            let target_dir = if let Some(ep) = extra_path {
                ep
            } else if let Some(ref tgt) = target
                && Path::new(tgt).is_absolute()
                && Path::new(tgt).is_file()
            {
                Path::new(tgt).parent().unwrap_or(&work_dir).to_path_buf()
            } else {
                work_dir.clone()
            };
            let opts = ImpactOpts { target, git_diff, max_depth, json };
            let res = execute_with_recovery(&target_dir, force_rebuild, |ws, idx| {
                run_impact_in_dir(ws, idx, &opts, Some(&work_dir), tty)
            });
            finish_query(res, 49_152, false, t0, DirectCmd::Impact)
        }
        "slice" => {
            let mut pos_args: Vec<&str> = Vec::new();
            for s in sub_args {
                if s.starts_with('-') {
                    maybe_record_cli_error();
                    eprintln!("zmap slice: unknown option '{s}'");
                    return 2;
                }
                pos_args.push(s.as_str());
            }
            if pos_args.is_empty() {
                maybe_record_cli_error();
                eprintln!("zmap slice: missing <symbol | file:symbol | file:start-end> argument");
                return 2;
            }
            let (specs, extra_path): (&[&str], Option<PathBuf>) = if pos_args.len() >= 2
                && let Some(&last) = pos_args.last()
                && (work_dir.join(last).is_dir()
                    || (pos_args.len() == 2
                        && !last.contains(':')
                        && (last.contains('/') || last.contains('\\') || last.starts_with('.'))
                        && !work_dir.join(last).is_file()))
            {
                (&pos_args[..pos_args.len() - 1], Some(work_dir.join(last)))
            } else {
                (&pos_args[..], None)
            };
            let target_dir = if let Some(ep) = extra_path {
                ep
            } else if let Some((fpart, _)) = crate::query::parse_slice_spec(specs[0])
                && Path::new(fpart).is_absolute()
                && Path::new(fpart).is_file()
            {
                Path::new(fpart).parent().unwrap_or(&work_dir).to_path_buf()
            } else {
                work_dir.clone()
            };
            let est_raw = 24_576usize.saturating_mul(specs.len()).min(131_072);
            let res = execute_with_recovery(&target_dir, force_rebuild, |ws, idx| {
                if specs.len() == 1 {
                    return run_slice_in_dir(ws, idx, specs[0], Some(&work_dir), json, tty);
                }
                let mut any_found = false;
                if json {
                    let mut merged = String::from("{\"slices\":[");
                    for (i, &sp) in specs.iter().enumerate() {
                        if i > 0 {
                            merged.push(',');
                        }
                        let (s, ok) = run_slice_in_dir(ws, idx, sp, Some(&work_dir), true, tty)?;
                        any_found |= ok;
                        merged.push_str(s.trim_end());
                    }
                    merged.push_str("]}\n");
                    Ok((merged, any_found))
                } else {
                    let mut combined = String::new();
                    for &sp in specs {
                        let (s, ok) = run_slice_in_dir(ws, idx, sp, Some(&work_dir), false, tty)?;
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
            finish_query(res, est_raw, false, t0, DirectCmd::Slice)
        }
        unknown => {
            if work_dir.join(unknown).exists()
                || unknown == "."
                || unknown.starts_with("--budget")
                || unknown.starts_with("--exported")
            {
                let mut synthesized = vec![args[0].clone(), "outline".to_string()];
                synthesized.extend_from_slice(&args[1..]);
                return run_from_args(synthesized);
            }
            maybe_record_cli_error();
            eprintln!("zmap: unknown subcommand '{unknown}' (run `zmap --help` for usage)");
            2
        }
    }
}
