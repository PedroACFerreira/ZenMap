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
    shim::run_shim,
    stats::{clear_stats, load_ledger, maybe_record_query, set_telemetry},
    sys,
    tools::{run_audit_agents, run_bench, run_doctor, run_unwire_agents, run_verify},
    wrapper::ShimKind,
};

const HELP_TEXT: &str = "\
zmap — Sub-5ms structural codebase map, call-graph refs, blast-radius impact & ctags shim

USAGE:
  zmap outline [path] [--depth N] [--exported] [--budget <tokens>] [--json]
  zmap def <symbol> [--json]
  zmap refs <symbol> [--callers] [--impls] [--no-tests] [--json]
  zmap impact [<symbol_or_file>] [--git-diff] [--depth N] [--json]
  zmap slice <file:symbol_or_line> [--json]

MANAGEMENT & DIAGNOSTICS:
  zmap --doctor [--json]                 Verify SIMD tier, private cache, companions & agent wiring
  zmap --verify [-C <dir>] [--json]      Verify every 4-KiB NH-SipHash MAC page of workspace index
  zmap --bench  [-C <dir>] [--json]      Run interleaved cold-build + warm-query self-benchmark
  zmap --audit-agents [--fix]            Inspect or install reversible coding-agent skills & rules
  zmap --unwire-agents                   Cleanly remove all ZenMap skills & fenced agent blocks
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
    let msg = crate::sys::sanitize_tty_str(&raw, io::stderr().is_terminal());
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
            // Unmap corrupted `.zmi` BEFORE `rebuild_after_corruption` so Windows never hits `DELETE_PENDING`!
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

pub fn run_from_args(args: Vec<String>) -> i32 {
    let arg0 = args.first().map(|s| s.as_str()).unwrap_or("zmap");
    let raw = args.get(1..).unwrap_or(&[]);
    if let Some(shim_kind) = ShimKind::from_arg0(arg0) {
        return run_shim(shim_kind, raw);
    }

    if raw.is_empty() {
        let _ = write_stdout(HELP_TEXT);
        return 0;
    }

    // Explicit `--shim <ctags|etags|readtags> [--] <args...>` entry point for tests & scripts
    if raw[0] == "--shim" {
        if raw.len() < 2 {
            eprintln!("zmap: --shim requires ctags, etags, or readtags");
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
    let mut clear_st = false;
    let mut doctor = false;
    let mut verify = false;
    let mut bench = false;
    let mut audit_agents = false;
    let mut unwire_agents = false;
    let mut stats_cmd = false;
    let mut telemetry_arg: Option<String> = None;
    let mut cache_arg: Option<String> = None;
    let mut rem: Vec<String> = Vec::with_capacity(raw.len());

    let mut i = 0usize;
    while i < raw.len() {
        let a = raw[i].as_str();
        match a {
            "-h" | "--help" | "help" if rem.is_empty() => {
                return write_stdout(HELP_TEXT);
            }
            "-V" | "--version" if rem.is_empty() => {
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
            "--doctor" => doctor = true,
            "--verify" => verify = true,
            "--bench" => bench = true,
            "--audit-agents" => audit_agents = true,
            "--unwire-agents" => unwire_agents = true,
            "--stats" => stats_cmd = true,
            "--clear-stats" => clear_st = true,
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

    let work_dir = match cwd {
        Some(d) => d,
        None => match std::env::current_dir() {
            Ok(d) => d,
            Err(e) => return map_io_err(&e),
        },
    };

    if let Some(tmode) = telemetry_arg {
        return match tmode.as_str() {
            "on" => match set_telemetry(true) {
                Ok(_) if json => write_stdout("{\"telemetry_enabled\":true}\n"),
                Ok(_) => write_stdout("zmap local redacted telemetry: enabled\n"),
                Err(e) => map_io_err(&e),
            },
            "off" => match set_telemetry(false) {
                Ok(_) if json => write_stdout("{\"telemetry_enabled\":false}\n"),
                Ok(_) => write_stdout("zmap local redacted telemetry: disabled\n"),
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
            return if json {
                write_stdout("{\"cleared\":true}\n")
            } else {
                write_stdout("zmap stats cleared\n")
            };
        }
    }

    if stats_cmd {
        let l = load_ledger();
        if json {
            return write_stdout(&format!(
                "{{\"telemetry_enabled\":{},\"total_queries\":{},\"warm_hits\":{},\"cold_builds\":{},\"worktree_pool_hits\":{},\"est_tokens_emitted\":{},\"est_tokens_saved\":{},\"total_elapsed_us\":{}}}\n",
                l.telemetry_enabled,
                l.total_queries,
                l.warm_hits,
                l.cold_builds,
                l.worktree_pool_hits,
                l.est_tokens_emitted,
                l.est_tokens_saved,
                l.total_elapsed_us
            ));
        }
        return write_stdout(&format!(
            "ZenMap Local Stats (telemetry: {}):\n  Queries      : {} ({} warm, {} cold builds, {} worktree pool hits)\n  Tokens saved : ~{} est. tokens ({} emitted)\n  Total time   : {:.2} ms\n",
            if l.telemetry_enabled { "on" } else { "off" },
            l.total_queries,
            l.warm_hits,
            l.cold_builds,
            l.worktree_pool_hits,
            l.est_tokens_saved,
            l.est_tokens_emitted,
            (l.total_elapsed_us as f64) / 1000.0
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
        return match run_audit_agents(agent_home.as_deref(), fix, json) {
            Ok(s) => write_stdout(&s),
            Err(e) => map_io_err(&e),
        };
    }
    if unwire_agents {
        return match run_unwire_agents(agent_home.as_deref()) {
            Ok(s) => write_stdout(&s),
            Err(e) => map_io_err(&e),
        };
    }
    if doctor {
        let target = rem.first().map(PathBuf::from).unwrap_or(work_dir);
        return match run_doctor(&target, json) {
            Ok(s) => write_stdout(&s),
            Err(e) => map_io_err(&e),
        };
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
        return match run_bench(&target, json) {
            Ok(s) => write_stdout(&s),
            Err(e) => map_io_err(&e),
        };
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
                    "--depth" | "-d" => {
                        k += 1;
                        let Some(Ok(n)) = sub_args.get(k).map(|v| v.parse::<usize>()) else {
                            eprintln!("zmap outline: --depth requires a non-negative integer");
                            return 2;
                        };
                        max_depth = Some(n.max(1));
                    }
                    s if s.starts_with("--depth=") => {
                        let Ok(n) = s["--depth=".len()..].parse::<usize>() else {
                            eprintln!("zmap outline: --depth requires a non-negative integer");
                            return 2;
                        };
                        max_depth = Some(n.max(1));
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
                        eprintln!("zmap outline: unknown option '{other}'");
                        return 2;
                    }
                    path_s => scope_arg = Some(path_s.to_string()),
                }
                k += 1;
            }

            let target = match &scope_arg {
                Some(p) => work_dir.join(p),
                None => work_dir.clone(),
            };
            let res = execute_with_recovery(&target, force_rebuild, |ws, idx| {
                let scope_rel = if let Ok(canon_t) = std::fs::canonicalize(&target)
                    && let Ok(rel) = canon_t.strip_prefix(&ws.root)
                {
                    rel.to_string_lossy().replace('\\', "/")
                } else {
                    String::new()
                };
                let opts = OutlineOpts { scope_rel, max_depth, exported_only, token_budget, json };
                run_outline(ws, idx, &opts, tty).map(|s| (s, true))
            });

            match res {
                Ok((opened, out, _)) => {
                    let est_raw = (opened.index.file_count() as usize) * 3200;
                    let pool_h = opened.build_stats.as_ref().map(|b| b.pool_hits).unwrap_or(0);
                    maybe_record_query(
                        opened.rebuilt,
                        pool_h,
                        out.len(),
                        est_raw,
                        t0.elapsed().as_micros() as u64,
                    );
                    write_stdout(&out)
                }
                Err(e) => map_io_err(&e),
            }
        }
        "def" => {
            let mut sym_opt: Option<&str> = None;
            let mut extra_dir: Option<PathBuf> = None;
            for s in sub_args {
                if s.starts_with('-') {
                    eprintln!("zmap def: unknown option '{s}'");
                    return 2;
                }
                if sym_opt.is_none() {
                    sym_opt = Some(s.as_str());
                } else if extra_dir.is_none() {
                    extra_dir = Some(work_dir.join(s));
                }
            }
            let Some(sym) = sym_opt else {
                eprintln!("zmap def: missing <symbol> argument");
                return 2;
            };
            let target_dir = extra_dir.unwrap_or_else(|| work_dir.clone());
            match execute_with_recovery(&target_dir, force_rebuild, |_ws, idx| {
                run_def(idx, sym, json, tty)
            }) {
                Ok((opened, out, found)) => {
                    let pool_h = opened.build_stats.as_ref().map(|b| b.pool_hits).unwrap_or(0);
                    maybe_record_query(
                        opened.rebuilt,
                        pool_h,
                        out.len(),
                        16_384,
                        t0.elapsed().as_micros() as u64,
                    );
                    if !out.is_empty() {
                        let _ = write_stdout(&out);
                    }
                    if found { 0 } else { 1 }
                }
                Err(e) => map_io_err(&e),
            }
        }
        "refs" => {
            let mut symbol: Option<String> = None;
            let mut extra_path: Option<PathBuf> = None;
            let mut callers_only = false;
            let mut impls_only = false;
            let mut no_tests = false;
            for a in sub_args {
                match a.as_str() {
                    "--callers" | "-c" => callers_only = true,
                    "--impls" | "-i" => impls_only = true,
                    "--no-tests" => no_tests = true,
                    other if other.starts_with('-') => {
                        eprintln!("zmap refs: unknown option '{other}'");
                        return 2;
                    }
                    s => {
                        if symbol.is_none() {
                            symbol = Some(s.to_string());
                        } else if extra_path.is_none() {
                            extra_path = Some(work_dir.join(s));
                        }
                    }
                }
            }
            let Some(symbol) = symbol else {
                eprintln!("zmap refs: missing <symbol> argument");
                return 2;
            };
            let target_dir = extra_path.unwrap_or_else(|| work_dir.clone());
            let opts = RefsOpts { symbol, callers_only, impls_only, no_tests, json };
            match execute_with_recovery(&target_dir, force_rebuild, |_ws, idx| {
                run_refs(idx, &opts, tty)
            }) {
                Ok((opened, out, found)) => {
                    let pool_h = opened.build_stats.as_ref().map(|b| b.pool_hits).unwrap_or(0);
                    maybe_record_query(
                        opened.rebuilt,
                        pool_h,
                        out.len(),
                        32_768,
                        t0.elapsed().as_micros() as u64,
                    );
                    if !out.is_empty() {
                        let _ = write_stdout(&out);
                    }
                    if found { 0 } else { 1 }
                }
                Err(e) => map_io_err(&e),
            }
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
                    "--depth" | "-d" => {
                        k += 1;
                        let Some(Ok(n)) = sub_args.get(k).map(|v| v.parse::<usize>()) else {
                            eprintln!("zmap impact: --depth requires a positive integer");
                            return 2;
                        };
                        max_depth = n.max(1);
                    }
                    s if s.starts_with("--depth=") => {
                        let Ok(n) = s["--depth=".len()..].parse::<usize>() else {
                            eprintln!("zmap impact: --depth requires a positive integer");
                            return 2;
                        };
                        max_depth = n.max(1);
                    }
                    other if other.starts_with('-') => {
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
            match execute_with_recovery(&target_dir, force_rebuild, |ws, idx| {
                run_impact_in_dir(ws, idx, &opts, Some(&work_dir), tty)
            }) {
                Ok((opened, out, found)) => {
                    let pool_h = opened.build_stats.as_ref().map(|b| b.pool_hits).unwrap_or(0);
                    maybe_record_query(
                        opened.rebuilt,
                        pool_h,
                        out.len(),
                        49_152,
                        t0.elapsed().as_micros() as u64,
                    );
                    if !out.is_empty() {
                        let _ = write_stdout(&out);
                    }
                    if found { 0 } else { 1 }
                }
                Err(e) => map_io_err(&e),
            }
        }
        "slice" => {
            let mut spec_opt: Option<String> = None;
            let mut extra_path: Option<PathBuf> = None;
            for s in sub_args {
                if s.starts_with('-') {
                    eprintln!("zmap slice: unknown option '{s}'");
                    return 2;
                }
                if spec_opt.is_none() {
                    spec_opt = Some(s.clone());
                } else if extra_path.is_none() {
                    extra_path = Some(work_dir.join(s));
                }
            }
            let Some(spec) = spec_opt else {
                eprintln!("zmap slice: missing <symbol | file:symbol | file:start-end> argument");
                return 2;
            };
            let target_dir = if let Some(ep) = extra_path {
                ep
            } else if let Some((fpart, _)) = crate::query::parse_slice_spec(&spec)
                && Path::new(fpart).is_absolute()
                && Path::new(fpart).is_file()
            {
                Path::new(fpart).parent().unwrap_or(&work_dir).to_path_buf()
            } else {
                work_dir.clone()
            };
            match execute_with_recovery(&target_dir, force_rebuild, |ws, idx| {
                run_slice_in_dir(ws, idx, &spec, Some(&work_dir), json, tty)
            }) {
                Ok((opened, out, found)) => {
                    let pool_h = opened.build_stats.as_ref().map(|b| b.pool_hits).unwrap_or(0);
                    maybe_record_query(
                        opened.rebuilt,
                        pool_h,
                        out.len(),
                        24_576,
                        t0.elapsed().as_micros() as u64,
                    );
                    if !out.is_empty() {
                        let _ = write_stdout(&out);
                    }
                    if found { 0 } else { 1 }
                }
                Err(e) => map_io_err(&e),
            }
        }
        unknown => {
            // Shorthand `zmap <existing_path> [--budget N] [--exported]` -> `zmap outline <existing_path> ...`
            if work_dir.join(unknown).exists()
                || unknown == "."
                || unknown.starts_with("--budget")
                || unknown.starts_with("--exported")
            {
                let mut synthesized = vec![args[0].clone(), "outline".to_string()];
                synthesized.extend_from_slice(&args[1..]);
                return run_from_args(synthesized);
            }
            eprintln!("zmap: unknown subcommand '{unknown}' (run `zmap --help` for usage)");
            2
        }
    }
}
