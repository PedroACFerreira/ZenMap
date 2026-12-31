//! Opt-in, local-only, redacted performance and token-savings ledger (`--telemetry`, `--stats`).
//!
//! Disabled by default. Never makes network calls and never records file paths, repo names, or
//! symbol identifiers — only aggregate integer counters inside `0600` `~/.cache/zmap/v1/stats.json`.

use std::{fmt::Write as _, fs, io, io::Read as _, io::Write as _, path::Path};

use crate::sys;

#[derive(Clone, Copy, Debug)]
pub(crate) enum TelemetryKind {
    Outline,
    Def { found: bool, qualified: bool },
    Refs { found: bool, qualified: bool },
    Impact { found: bool },
    Slice { found: bool },
    CliError,
    ShimCtags,
    ShimCtagsFallback,
    ShimReadtags,
    ShimAstGrepNarrowedIdx,
    ShimAstGrepNarrowedZrg,
    ShimAstGrepEmpty,
    ShimAstGrepSmallFiles,
    ShimAstGrepFbSubcmd,
    ShimAstGrepFbRewriteCfg,
    ShimAstGrepFbDollarNoLang,
    ShimAstGrepFbOverCap,
    ShimAstGrepFbNoAnchor,
    ShimAstGrepFbFlag,
}

impl TelemetryKind {
    #[inline]
    fn is_shim(self) -> bool {
        !matches!(
            self,
            Self::Outline
                | Self::Def { .. }
                | Self::Refs { .. }
                | Self::Impact { .. }
                | Self::Slice { .. }
                | Self::CliError
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct StatsLedger {
    pub telemetry_enabled: bool,
    pub total_queries: u64,
    pub shim_queries: u64,
    pub warm_hits: u64,
    pub cold_builds: u64,
    pub worktree_pool_hits: u64,
    pub est_tokens_emitted: u64,
    pub est_tokens_saved: u64,
    pub total_elapsed_us: u64,
    pub direct_elapsed_us: u64,
    pub shim_elapsed_us: u64,
    pub cold_build_elapsed_us: u64,
    pub max_elapsed_us: u64,
    pub cmd_outline: u64,
    pub cmd_def: u64,
    pub cmd_refs: u64,
    pub cmd_impact: u64,
    pub cmd_slice: u64,
    pub cli_errors: u64,
    pub miss_def: u64,
    pub miss_refs: u64,
    pub miss_impact: u64,
    pub miss_slice: u64,
    pub miss_qualified: u64,
    pub shim_ctags: u64,
    pub shim_ctags_fb: u64,
    pub shim_readtags: u64,
    pub ag_narrowed_idx: u64,
    pub ag_narrowed_zrg: u64,
    pub ag_empty: u64,
    pub ag_small_files: u64,
    pub ag_fb_subcmd: u64,
    pub ag_fb_rewrite_cfg: u64,
    pub ag_fb_dollar_nolang: u64,
    pub ag_fb_over_cap: u64,
    pub ag_fb_no_anchor: u64,
    pub ag_fb_flag: u64,
}

fn find_json_val<'a>(json: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0usize;
    while i + key.len() + 3 <= json.len() {
        if json[i] == b'"'
            && &json[i + 1..i + 1 + key.len()] == key
            && json[i + 1 + key.len()] == b'"'
        {
            let mut rest = &json[i + 2 + key.len()..];
            while let Some((&b, tail)) = rest.split_first() {
                if !b.is_ascii_whitespace() {
                    return (b == b':').then(|| tail.trim_ascii_start());
                }
                rest = tail;
            }
            return None;
        }
        i += 1;
    }
    None
}

fn parse_u64_field(json: &[u8], key: &[u8]) -> u64 {
    let Some(rest) = find_json_val(json, key) else { return 0 };
    let mut acc = 0u64;
    for &b in rest {
        if !b.is_ascii_digit() {
            break;
        }
        acc = acc.saturating_mul(10).saturating_add((b - b'0') as u64);
    }
    acc
}

fn parse_bool_field(json: &[u8], key: &[u8]) -> bool {
    find_json_val(json, key).is_some_and(|r| r.starts_with(b"true"))
}

pub(crate) fn format_ledger_json(l: &StatsLedger) -> String {
    let direct_q = l.total_queries.saturating_sub(l.shim_queries);
    let mut s = String::with_capacity(640);
    let _ = writeln!(
        s,
        "{{\"telemetry_enabled\":{},\"total_queries\":{},\"direct_queries\":{},\"shim_queries\":{},\"warm_hits\":{},\"cold_builds\":{},\"worktree_pool_hits\":{},\"est_tokens_emitted\":{},\"est_tokens_saved\":{},\"total_elapsed_us\":{},\"direct_elapsed_us\":{},\"shim_elapsed_us\":{},\"cold_build_elapsed_us\":{},\"max_elapsed_us\":{},\"cmd_outline\":{},\"cmd_def\":{},\"cmd_refs\":{},\"cmd_impact\":{},\"cmd_slice\":{},\"cli_errors\":{},\"miss_def\":{},\"miss_refs\":{},\"miss_impact\":{},\"miss_slice\":{},\"miss_qualified\":{},\"shim_ctags\":{},\"shim_ctags_fb\":{},\"shim_readtags\":{},\"ag_narrowed_idx\":{},\"ag_narrowed_zrg\":{},\"ag_empty\":{},\"ag_small_files\":{},\"ag_fb_subcmd\":{},\"ag_fb_rewrite_cfg\":{},\"ag_fb_dollar_nolang\":{},\"ag_fb_over_cap\":{},\"ag_fb_no_anchor\":{},\"ag_fb_flag\":{}}}",
        l.telemetry_enabled,
        l.total_queries,
        direct_q,
        l.shim_queries,
        l.warm_hits,
        l.cold_builds,
        l.worktree_pool_hits,
        l.est_tokens_emitted,
        l.est_tokens_saved,
        l.total_elapsed_us,
        l.direct_elapsed_us,
        l.shim_elapsed_us,
        l.cold_build_elapsed_us,
        l.max_elapsed_us,
        l.cmd_outline,
        l.cmd_def,
        l.cmd_refs,
        l.cmd_impact,
        l.cmd_slice,
        l.cli_errors,
        l.miss_def,
        l.miss_refs,
        l.miss_impact,
        l.miss_slice,
        l.miss_qualified,
        l.shim_ctags,
        l.shim_ctags_fb,
        l.shim_readtags,
        l.ag_narrowed_idx,
        l.ag_narrowed_zrg,
        l.ag_empty,
        l.ag_small_files,
        l.ag_fb_subcmd,
        l.ag_fb_rewrite_cfg,
        l.ag_fb_dollar_nolang,
        l.ag_fb_over_cap,
        l.ag_fb_no_anchor,
        l.ag_fb_flag,
    );
    s
}

fn load_ledger_from_dir(dir: &Path) -> StatsLedger {
    let Ok((mut f, m)) = sys::open_private_cache_readonly(&dir.join("stats.json")) else {
        return StatsLedger::default();
    };
    if m.size == 0 || m.size > 65_536 {
        return StatsLedger::default();
    }
    let mut raw = Vec::with_capacity(m.size as usize);
    if f.read_to_end(&mut raw).is_err() {
        return StatsLedger::default();
    }
    StatsLedger {
        telemetry_enabled: parse_bool_field(&raw, b"telemetry_enabled"),
        total_queries: parse_u64_field(&raw, b"total_queries"),
        shim_queries: parse_u64_field(&raw, b"shim_queries"),
        warm_hits: parse_u64_field(&raw, b"warm_hits"),
        cold_builds: parse_u64_field(&raw, b"cold_builds"),
        worktree_pool_hits: parse_u64_field(&raw, b"worktree_pool_hits"),
        est_tokens_emitted: parse_u64_field(&raw, b"est_tokens_emitted"),
        est_tokens_saved: parse_u64_field(&raw, b"est_tokens_saved"),
        total_elapsed_us: parse_u64_field(&raw, b"total_elapsed_us"),
        direct_elapsed_us: parse_u64_field(&raw, b"direct_elapsed_us"),
        shim_elapsed_us: parse_u64_field(&raw, b"shim_elapsed_us"),
        cold_build_elapsed_us: parse_u64_field(&raw, b"cold_build_elapsed_us"),
        max_elapsed_us: parse_u64_field(&raw, b"max_elapsed_us"),
        cmd_outline: parse_u64_field(&raw, b"cmd_outline"),
        cmd_def: parse_u64_field(&raw, b"cmd_def"),
        cmd_refs: parse_u64_field(&raw, b"cmd_refs"),
        cmd_impact: parse_u64_field(&raw, b"cmd_impact"),
        cmd_slice: parse_u64_field(&raw, b"cmd_slice"),
        cli_errors: parse_u64_field(&raw, b"cli_errors"),
        miss_def: parse_u64_field(&raw, b"miss_def"),
        miss_refs: parse_u64_field(&raw, b"miss_refs"),
        miss_impact: parse_u64_field(&raw, b"miss_impact"),
        miss_slice: parse_u64_field(&raw, b"miss_slice"),
        miss_qualified: parse_u64_field(&raw, b"miss_qualified"),
        shim_ctags: parse_u64_field(&raw, b"shim_ctags"),
        shim_ctags_fb: parse_u64_field(&raw, b"shim_ctags_fb"),
        shim_readtags: parse_u64_field(&raw, b"shim_readtags"),
        ag_narrowed_idx: parse_u64_field(&raw, b"ag_narrowed_idx"),
        ag_narrowed_zrg: parse_u64_field(&raw, b"ag_narrowed_zrg"),
        ag_empty: parse_u64_field(&raw, b"ag_empty"),
        ag_small_files: parse_u64_field(&raw, b"ag_small_files"),
        ag_fb_subcmd: parse_u64_field(&raw, b"ag_fb_subcmd"),
        ag_fb_rewrite_cfg: parse_u64_field(&raw, b"ag_fb_rewrite_cfg"),
        ag_fb_dollar_nolang: parse_u64_field(&raw, b"ag_fb_dollar_nolang"),
        ag_fb_over_cap: parse_u64_field(&raw, b"ag_fb_over_cap"),
        ag_fb_no_anchor: parse_u64_field(&raw, b"ag_fb_no_anchor"),
        ag_fb_flag: parse_u64_field(&raw, b"ag_fb_flag"),
    }
}

pub(crate) fn load_ledger() -> StatsLedger {
    sys::cache_root_dir().map(|d| load_ledger_from_dir(&d)).unwrap_or_default()
}

fn write_ledger_unlocked(dir: &Path, l: &StatsLedger) -> io::Result<()> {
    let (mut f, tmp) = sys::create_private_temp_file(dir, "stats")?;
    let s = format_ledger_json(l);
    let write_res = f.write_all(s.as_bytes()).and_then(|()| f.sync_data());
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sys::atomic_replace_file(&tmp, &dir.join("stats.json")).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

pub(crate) fn set_telemetry(enabled: bool) -> io::Result<StatsLedger> {
    let dir = sys::ensure_cache_root()?;
    let _guard = sys::acquire_exclusive_lock(&dir.join("stats.lock"))?;
    let mut l = load_ledger_from_dir(&dir);
    l.telemetry_enabled = enabled;
    write_ledger_unlocked(&dir, &l)?;
    Ok(l)
}

pub(crate) fn clear_stats() -> io::Result<()> {
    let dir = sys::ensure_cache_root()?;
    let _guard = sys::acquire_exclusive_lock(&dir.join("stats.lock"))?;
    let prev = load_ledger_from_dir(&dir);
    let l = StatsLedger { telemetry_enabled: prev.telemetry_enabled, ..Default::default() };
    write_ledger_unlocked(&dir, &l)
}

pub(crate) fn maybe_record_cli_error() {
    if let Some(dir) = sys::cache_root_dir() {
        maybe_record_query_full(&dir, false, 0, 0, 0, 0, TelemetryKind::CliError);
    }
}

pub(crate) fn maybe_record_query(
    dir: &Path,
    rebuilt: bool,
    pool_hits: usize,
    emitted_bytes: usize,
    est_raw_repo_bytes: usize,
    elapsed_us: u64,
    kind: TelemetryKind,
) {
    maybe_record_query_full(
        dir,
        rebuilt,
        pool_hits,
        emitted_bytes,
        est_raw_repo_bytes,
        elapsed_us,
        kind,
    );
}

pub(crate) fn maybe_record_shim_query(
    rebuilt: bool,
    pool_hits: usize,
    emitted_bytes: usize,
    est_raw_repo_bytes: usize,
    elapsed_us: u64,
    kind: TelemetryKind,
) {
    if let Some(dir) = sys::cache_root_dir() {
        maybe_record_query_full(
            &dir,
            rebuilt,
            pool_hits,
            emitted_bytes,
            est_raw_repo_bytes,
            elapsed_us,
            kind,
        );
    }
}

fn maybe_record_query_full(
    dir: &Path,
    rebuilt: bool,
    pool_hits: usize,
    emitted_bytes: usize,
    est_raw_repo_bytes: usize,
    elapsed_us: u64,
    kind: TelemetryKind,
) {
    if std::env::var_os("ZMAP_CACHE_DIR").is_none()
        && ["RUST_TEST_THREADS", "NEXTEST", "NEXTEST_RUN_ID"]
            .iter()
            .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
    {
        return;
    }
    if !load_ledger_from_dir(dir).telemetry_enabled {
        return;
    }
    let Ok(guard) = sys::open_private_rw(&dir.join("stats.lock"), false) else { return };
    if sys::try_lock_exclusive(&guard).is_err() {
        return;
    }
    let mut l = load_ledger_from_dir(dir);
    if !l.telemetry_enabled {
        return;
    }

    if matches!(kind, TelemetryKind::CliError) {
        l.cli_errors = l.cli_errors.saturating_add(1);
    } else {
        let is_shim = kind.is_shim();
        l.total_queries = l.total_queries.saturating_add(1);
        if is_shim {
            l.shim_queries = l.shim_queries.saturating_add(1);
            l.shim_elapsed_us = l.shim_elapsed_us.saturating_add(elapsed_us);
        } else {
            l.direct_elapsed_us = l.direct_elapsed_us.saturating_add(elapsed_us);
        }
        if rebuilt {
            l.cold_builds = l.cold_builds.saturating_add(1);
            l.cold_build_elapsed_us = l.cold_build_elapsed_us.saturating_add(elapsed_us);
        } else {
            l.warm_hits = l.warm_hits.saturating_add(1);
        }
        if elapsed_us > l.max_elapsed_us {
            l.max_elapsed_us = elapsed_us;
        }
        l.worktree_pool_hits = l.worktree_pool_hits.saturating_add(pool_hits as u64);
        let emitted_toks = (emitted_bytes / 4).max(1) as u64;
        let raw_toks = (est_raw_repo_bytes / 4) as u64;
        l.est_tokens_emitted = l.est_tokens_emitted.saturating_add(emitted_toks);
        l.est_tokens_saved =
            l.est_tokens_saved.saturating_add(raw_toks.saturating_sub(emitted_toks));
        l.total_elapsed_us = l.total_elapsed_us.saturating_add(elapsed_us);

        match kind {
            TelemetryKind::Outline => l.cmd_outline = l.cmd_outline.saturating_add(1),
            TelemetryKind::Def { found, qualified } => {
                l.cmd_def = l.cmd_def.saturating_add(1);
                if !found {
                    l.miss_def = l.miss_def.saturating_add(1);
                    if qualified {
                        l.miss_qualified = l.miss_qualified.saturating_add(1);
                    }
                }
            }
            TelemetryKind::Refs { found, qualified } => {
                l.cmd_refs = l.cmd_refs.saturating_add(1);
                if !found {
                    l.miss_refs = l.miss_refs.saturating_add(1);
                    if qualified {
                        l.miss_qualified = l.miss_qualified.saturating_add(1);
                    }
                }
            }
            TelemetryKind::Impact { found } => {
                l.cmd_impact = l.cmd_impact.saturating_add(1);
                if !found {
                    l.miss_impact = l.miss_impact.saturating_add(1);
                }
            }
            TelemetryKind::Slice { found } => {
                l.cmd_slice = l.cmd_slice.saturating_add(1);
                if !found {
                    l.miss_slice = l.miss_slice.saturating_add(1);
                }
            }
            TelemetryKind::CliError => {}
            TelemetryKind::ShimCtags => l.shim_ctags = l.shim_ctags.saturating_add(1),
            TelemetryKind::ShimCtagsFallback => l.shim_ctags_fb = l.shim_ctags_fb.saturating_add(1),
            TelemetryKind::ShimReadtags => l.shim_readtags = l.shim_readtags.saturating_add(1),
            TelemetryKind::ShimAstGrepNarrowedIdx => {
                l.ag_narrowed_idx = l.ag_narrowed_idx.saturating_add(1)
            }
            TelemetryKind::ShimAstGrepNarrowedZrg => {
                l.ag_narrowed_zrg = l.ag_narrowed_zrg.saturating_add(1)
            }
            TelemetryKind::ShimAstGrepEmpty => l.ag_empty = l.ag_empty.saturating_add(1),
            TelemetryKind::ShimAstGrepSmallFiles => {
                l.ag_small_files = l.ag_small_files.saturating_add(1)
            }
            TelemetryKind::ShimAstGrepFbSubcmd => l.ag_fb_subcmd = l.ag_fb_subcmd.saturating_add(1),
            TelemetryKind::ShimAstGrepFbRewriteCfg => {
                l.ag_fb_rewrite_cfg = l.ag_fb_rewrite_cfg.saturating_add(1)
            }
            TelemetryKind::ShimAstGrepFbDollarNoLang => {
                l.ag_fb_dollar_nolang = l.ag_fb_dollar_nolang.saturating_add(1)
            }
            TelemetryKind::ShimAstGrepFbOverCap => {
                l.ag_fb_over_cap = l.ag_fb_over_cap.saturating_add(1)
            }
            TelemetryKind::ShimAstGrepFbNoAnchor => {
                l.ag_fb_no_anchor = l.ag_fb_no_anchor.saturating_add(1)
            }
            TelemetryKind::ShimAstGrepFbFlag => l.ag_fb_flag = l.ag_fb_flag.saturating_add(1),
        }
    }

    let _ = write_ledger_unlocked(dir, &l);
    drop(guard);
}
