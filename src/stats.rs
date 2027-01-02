//! Opt-in, local-only, redacted performance and token-savings ledger (`--telemetry`, `--stats`).
//!
//! Disabled by default. Never makes network calls and never records file paths, repo names, or
//! symbol identifiers — only aggregate integer counters inside `0600` `~/.cache/zmap/v1/stats.json`.

use std::{fmt::Write as _, fs, io, io::Read as _, io::Write as _, path::Path};

use crate::sys;

#[derive(Clone, Copy, Debug)]
pub(crate) enum CliErrCategory {
    Subcmd,
    Flag,
    Arg,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SliceMissKind {
    MissingFile,
    MissingSymInFile,
    BareSym,
    OutOfBoundsLine,
}

impl SliceMissKind {
    #[inline]
    pub(crate) const fn hint_tag(self) -> &'static str {
        match self {
            Self::MissingFile => "slice-missing-file",
            Self::MissingSymInFile => "slice-missing-sym",
            Self::BareSym => "slice-bare-sym",
            Self::OutOfBoundsLine => "slice-oob-line",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum TelemetryKind {
    Outline,
    Files,
    Def { found: bool, qualified: bool },
    Refs { found: bool, qualified: bool },
    Impact { found: bool },
    Slice { found: bool, miss: Option<SliceMissKind> },
    CliError { cat: CliErrCategory },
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
                | Self::Files
                | Self::Def { .. }
                | Self::Refs { .. }
                | Self::Impact { .. }
                | Self::Slice { .. }
                | Self::CliError { .. }
        )
    }
}

const STATS_PADDED_BYTES: usize = 1536;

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
    pub cli_err_subcmd: u64,
    pub cli_err_flag: u64,
    pub cli_err_arg: u64,
    pub last_cli_err_hint: String,
    pub miss_def: u64,
    pub miss_refs: u64,
    pub miss_impact: u64,
    pub miss_slice: u64,
    pub miss_slice_file: u64,
    pub miss_slice_sym: u64,
    pub miss_slice_line: u64,
    pub miss_qualified: u64,
    pub last_miss_hint: String,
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
    pub cmd_files: u64,
    pub miss_slice_bare: u64,
    pub cold_initial: u64,
    pub cold_changed: u64,
    pub cold_forced: u64,
    pub queries_since_err: u64,
    pub queries_since_miss: u64,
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

fn parse_str_field(json: &[u8], key: &[u8]) -> String {
    let Some(rest) = find_json_val(json, key) else { return String::new() };
    let Some((&b'"', tail)) = rest.split_first() else { return String::new() };
    let end = tail.iter().position(|&b| b == b'"' || b == b'\\').unwrap_or(0);
    let slice = &tail[..end.min(28)];
    if slice.iter().all(|&b| b.is_ascii_lowercase() || b == b'-') {
        String::from_utf8_lossy(slice).into_owned()
    } else {
        String::new()
    }
}

/// Strictly redacts CLI error hints to zero-PII shape tokens:
/// only lowercase ASCII flag names (`--unknown-flag`, `-x`) with any `=value` stripped,
/// or static category tags (`unknown-subcmd`, `missing-arg`, `bad-number`, `bad-kind`, `empty-scope`).
pub(crate) fn sanitize_cli_err_hint(raw_hint: &str) -> String {
    if raw_hint.starts_with('-') {
        let tok = raw_hint.split('=').next().unwrap_or(raw_hint);
        if (2..=26).contains(&tok.len())
            && tok.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
            && tok.bytes().any(|b| b.is_ascii_lowercase())
        {
            return tok.to_string();
        }
        if tok.len() == 2 && tok.as_bytes()[0] == b'-' && tok.as_bytes()[1].is_ascii_alphabetic() {
            return format!("-{}", (tok.as_bytes()[1] as char).to_ascii_lowercase());
        }
        return "bad-flag".to_string();
    }
    match raw_hint {
        "unknown-subcmd" | "missing-arg" | "bad-number" | "bad-kind" | "bad-lang"
        | "empty-scope" => raw_hint.to_string(),
        _ => "cli-error".to_string(),
    }
}

fn sanitize_miss_hint(raw_hint: &str) -> String {
    match raw_hint {
        "def-bare" | "def-qual" | "refs-bare" | "refs-qual" | "impact-miss"
        | "slice-missing-file" | "slice-missing-sym" | "slice-bare-sym" | "slice-oob-line" => {
            raw_hint.to_string()
        }
        _ => String::new(),
    }
}

fn format_ledger_json_inner(l: &StatsLedger, pad_to: Option<usize>) -> String {
    let direct_q = l.total_queries.saturating_sub(l.shim_queries);
    let safe_hint = if l.last_cli_err_hint.is_empty() {
        String::new()
    } else {
        sanitize_cli_err_hint(&l.last_cli_err_hint)
    };
    let safe_miss = sanitize_miss_hint(&l.last_miss_hint);
    let mut s = String::with_capacity(pad_to.unwrap_or(960));
    let _ = write!(
        s,
        "{{\"telemetry_enabled\":{},\"total_queries\":{},\"direct_queries\":{},\"shim_queries\":{},\"warm_hits\":{},\"cold_builds\":{},\"worktree_pool_hits\":{},\"est_tokens_emitted\":{},\"est_tokens_saved\":{},\"total_elapsed_us\":{},\"direct_elapsed_us\":{},\"shim_elapsed_us\":{},\"cold_build_elapsed_us\":{},\"max_elapsed_us\":{},\"cmd_outline\":{},\"cmd_def\":{},\"cmd_refs\":{},\"cmd_impact\":{},\"cmd_slice\":{},\"cli_errors\":{},\"cli_err_subcmd\":{},\"cli_err_flag\":{},\"cli_err_arg\":{},\"last_cli_err_hint\":\"{}\",\"miss_def\":{},\"miss_refs\":{},\"miss_impact\":{},\"miss_slice\":{},\"miss_slice_file\":{},\"miss_slice_sym\":{},\"miss_slice_line\":{},\"miss_qualified\":{},\"last_miss_hint\":\"{}\",\"shim_ctags\":{},\"shim_ctags_fb\":{},\"shim_readtags\":{},\"ag_narrowed_idx\":{},\"ag_narrowed_zrg\":{},\"ag_empty\":{},\"ag_small_files\":{},\"ag_fb_subcmd\":{},\"ag_fb_rewrite_cfg\":{},\"ag_fb_dollar_nolang\":{},\"ag_fb_over_cap\":{},\"ag_fb_no_anchor\":{},\"ag_fb_flag\":{},\"cmd_files\":{},\"miss_slice_bare\":{},\"cold_initial\":{},\"cold_changed\":{},\"cold_forced\":{},\"queries_since_err\":{},\"queries_since_miss\":{}}}",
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
        l.cli_err_subcmd,
        l.cli_err_flag,
        l.cli_err_arg,
        safe_hint,
        l.miss_def,
        l.miss_refs,
        l.miss_impact,
        l.miss_slice,
        l.miss_slice_file,
        l.miss_slice_sym,
        l.miss_slice_line,
        l.miss_qualified,
        safe_miss,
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
        l.cmd_files,
        l.miss_slice_bare,
        l.cold_initial,
        l.cold_changed,
        l.cold_forced,
        l.queries_since_err,
        l.queries_since_miss,
    );
    if let Some(target) = pad_to
        && s.len() + 1 < target
    {
        let pad_spaces = target - 1 - s.len();
        s.extend(std::iter::repeat_n(' ', pad_spaces));
    }
    s.push('\n');
    s
}

pub(crate) fn format_ledger_json(l: &StatsLedger) -> String {
    format_ledger_json_inner(l, None)
}

fn parse_ledger_bytes(raw: &[u8]) -> StatsLedger {
    StatsLedger {
        telemetry_enabled: parse_bool_field(raw, b"telemetry_enabled"),
        total_queries: parse_u64_field(raw, b"total_queries"),
        shim_queries: parse_u64_field(raw, b"shim_queries"),
        warm_hits: parse_u64_field(raw, b"warm_hits"),
        cold_builds: parse_u64_field(raw, b"cold_builds"),
        worktree_pool_hits: parse_u64_field(raw, b"worktree_pool_hits"),
        est_tokens_emitted: parse_u64_field(raw, b"est_tokens_emitted"),
        est_tokens_saved: parse_u64_field(raw, b"est_tokens_saved"),
        total_elapsed_us: parse_u64_field(raw, b"total_elapsed_us"),
        direct_elapsed_us: parse_u64_field(raw, b"direct_elapsed_us"),
        shim_elapsed_us: parse_u64_field(raw, b"shim_elapsed_us"),
        cold_build_elapsed_us: parse_u64_field(raw, b"cold_build_elapsed_us"),
        max_elapsed_us: parse_u64_field(raw, b"max_elapsed_us"),
        cmd_outline: parse_u64_field(raw, b"cmd_outline"),
        cmd_def: parse_u64_field(raw, b"cmd_def"),
        cmd_refs: parse_u64_field(raw, b"cmd_refs"),
        cmd_impact: parse_u64_field(raw, b"cmd_impact"),
        cmd_slice: parse_u64_field(raw, b"cmd_slice"),
        cli_errors: parse_u64_field(raw, b"cli_errors"),
        cli_err_subcmd: parse_u64_field(raw, b"cli_err_subcmd"),
        cli_err_flag: parse_u64_field(raw, b"cli_err_flag"),
        cli_err_arg: parse_u64_field(raw, b"cli_err_arg"),
        last_cli_err_hint: parse_str_field(raw, b"last_cli_err_hint"),
        miss_def: parse_u64_field(raw, b"miss_def"),
        miss_refs: parse_u64_field(raw, b"miss_refs"),
        miss_impact: parse_u64_field(raw, b"miss_impact"),
        miss_slice: parse_u64_field(raw, b"miss_slice"),
        miss_slice_file: parse_u64_field(raw, b"miss_slice_file"),
        miss_slice_sym: parse_u64_field(raw, b"miss_slice_sym"),
        miss_slice_line: parse_u64_field(raw, b"miss_slice_line"),
        miss_qualified: parse_u64_field(raw, b"miss_qualified"),
        last_miss_hint: sanitize_miss_hint(&parse_str_field(raw, b"last_miss_hint")),
        shim_ctags: parse_u64_field(raw, b"shim_ctags"),
        shim_ctags_fb: parse_u64_field(raw, b"shim_ctags_fb"),
        shim_readtags: parse_u64_field(raw, b"shim_readtags"),
        ag_narrowed_idx: parse_u64_field(raw, b"ag_narrowed_idx"),
        ag_narrowed_zrg: parse_u64_field(raw, b"ag_narrowed_zrg"),
        ag_empty: parse_u64_field(raw, b"ag_empty"),
        ag_small_files: parse_u64_field(raw, b"ag_small_files"),
        ag_fb_subcmd: parse_u64_field(raw, b"ag_fb_subcmd"),
        ag_fb_rewrite_cfg: parse_u64_field(raw, b"ag_fb_rewrite_cfg"),
        ag_fb_dollar_nolang: parse_u64_field(raw, b"ag_fb_dollar_nolang"),
        ag_fb_over_cap: parse_u64_field(raw, b"ag_fb_over_cap"),
        ag_fb_no_anchor: parse_u64_field(raw, b"ag_fb_no_anchor"),
        ag_fb_flag: parse_u64_field(raw, b"ag_fb_flag"),
        cmd_files: parse_u64_field(raw, b"cmd_files"),
        miss_slice_bare: parse_u64_field(raw, b"miss_slice_bare"),
        cold_initial: parse_u64_field(raw, b"cold_initial"),
        cold_changed: parse_u64_field(raw, b"cold_changed"),
        cold_forced: parse_u64_field(raw, b"cold_forced"),
        queries_since_err: parse_u64_field(raw, b"queries_since_err"),
        queries_since_miss: parse_u64_field(raw, b"queries_since_miss"),
    }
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
    parse_ledger_bytes(&raw)
}

pub(crate) fn load_ledger() -> StatsLedger {
    sys::cache_root_dir().map(|d| load_ledger_from_dir(&d)).unwrap_or_default()
}

fn write_ledger_unlocked(dir: &Path, l: &StatsLedger) -> io::Result<()> {
    let (mut f, tmp) = sys::create_private_temp_file(dir, "stats")?;
    let s = format_ledger_json_inner(l, Some(STATS_PADDED_BYTES));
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

#[allow(dead_code)]
pub(crate) fn maybe_record_cli_error() {
    maybe_record_cli_error_detail(CliErrCategory::Arg, "cli-error");
}

pub(crate) fn maybe_record_cli_error_detail(cat: CliErrCategory, raw_hint: &str) {
    if let Some(dir) = sys::cache_root_dir() {
        let safe = sanitize_cli_err_hint(raw_hint);
        maybe_record_query_inner(
            &dir,
            false,
            None,
            0,
            0,
            0,
            0,
            TelemetryKind::CliError { cat },
            Some(&safe),
        );
    }
}

#[allow(dead_code)]
pub(crate) fn maybe_record_query(
    dir: &Path,
    rebuilt: bool,
    pool_hits: usize,
    emitted_bytes: usize,
    est_raw_repo_bytes: usize,
    elapsed_us: u64,
    kind: TelemetryKind,
) {
    let cause = rebuilt.then_some(crate::index::RebuildCause::Changed);
    maybe_record_query_with_cause(
        dir,
        rebuilt,
        cause,
        pool_hits,
        emitted_bytes,
        est_raw_repo_bytes,
        elapsed_us,
        kind,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_record_query_with_cause(
    dir: &Path,
    rebuilt: bool,
    rebuild_cause: Option<crate::index::RebuildCause>,
    pool_hits: usize,
    emitted_bytes: usize,
    est_raw_repo_bytes: usize,
    elapsed_us: u64,
    kind: TelemetryKind,
) {
    maybe_record_query_inner(
        dir,
        rebuilt,
        rebuild_cause,
        pool_hits,
        emitted_bytes,
        est_raw_repo_bytes,
        elapsed_us,
        kind,
        None,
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
        let cause = rebuilt.then_some(crate::index::RebuildCause::Changed);
        maybe_record_query_inner(
            &dir,
            rebuilt,
            cause,
            pool_hits,
            emitted_bytes,
            est_raw_repo_bytes,
            elapsed_us,
            kind,
            None,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn maybe_record_query_inner(
    dir: &Path,
    rebuilt: bool,
    rebuild_cause: Option<crate::index::RebuildCause>,
    pool_hits: usize,
    emitted_bytes: usize,
    est_raw_repo_bytes: usize,
    elapsed_us: u64,
    kind: TelemetryKind,
    cli_hint: Option<&str>,
) {
    if std::env::var_os("ZMAP_CACHE_DIR").is_none()
        && ["RUST_TEST_THREADS", "NEXTEST", "NEXTEST_RUN_ID"]
            .iter()
            .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
    {
        return;
    }
    let stats_path = dir.join("stats.json");
    if fs::symlink_metadata(&stats_path).is_err() {
        return;
    }
    let Ok(guard) = sys::open_private_rw(&dir.join("stats.lock"), true) else { return };
    if sys::try_lock_exclusive(&guard).is_err() {
        return;
    }
    let Ok(mut sf) = sys::open_private_rw(&stats_path, false) else {
        drop(guard);
        return;
    };
    let mut raw = Vec::with_capacity(STATS_PADDED_BYTES + 256);
    if sf.read_to_end(&mut raw).is_err() || raw.is_empty() || raw.len() > 65_536 {
        drop(sf);
        drop(guard);
        return;
    }
    if !parse_bool_field(&raw, b"telemetry_enabled") {
        drop(sf);
        drop(guard);
        return;
    }
    let mut l = parse_ledger_bytes(&raw);

    if let TelemetryKind::CliError { cat } = kind {
        l.cli_errors = l.cli_errors.saturating_add(1);
        l.queries_since_err = 0;
        match cat {
            CliErrCategory::Subcmd => l.cli_err_subcmd = l.cli_err_subcmd.saturating_add(1),
            CliErrCategory::Flag => l.cli_err_flag = l.cli_err_flag.saturating_add(1),
            CliErrCategory::Arg => l.cli_err_arg = l.cli_err_arg.saturating_add(1),
        }
        if let Some(h) = cli_hint {
            l.last_cli_err_hint = sanitize_cli_err_hint(h);
        }
    } else {
        let is_shim = kind.is_shim();
        l.total_queries = l.total_queries.saturating_add(1);
        l.queries_since_err = l.queries_since_err.saturating_add(1);
        if is_shim {
            l.shim_queries = l.shim_queries.saturating_add(1);
            l.shim_elapsed_us = l.shim_elapsed_us.saturating_add(elapsed_us);
        } else {
            l.direct_elapsed_us = l.direct_elapsed_us.saturating_add(elapsed_us);
        }
        if rebuilt {
            l.cold_builds = l.cold_builds.saturating_add(1);
            l.cold_build_elapsed_us = l.cold_build_elapsed_us.saturating_add(elapsed_us);
            match rebuild_cause {
                Some(crate::index::RebuildCause::Initial) => {
                    l.cold_initial = l.cold_initial.saturating_add(1);
                }
                Some(crate::index::RebuildCause::Forced) => {
                    l.cold_forced = l.cold_forced.saturating_add(1);
                }
                Some(crate::index::RebuildCause::Changed) | None => {
                    l.cold_changed = l.cold_changed.saturating_add(1);
                }
            }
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

        let mut was_miss = false;
        match kind {
            TelemetryKind::Outline => l.cmd_outline = l.cmd_outline.saturating_add(1),
            TelemetryKind::Files => l.cmd_files = l.cmd_files.saturating_add(1),
            TelemetryKind::Def { found, qualified } => {
                l.cmd_def = l.cmd_def.saturating_add(1);
                if !found {
                    was_miss = true;
                    l.miss_def = l.miss_def.saturating_add(1);
                    if qualified {
                        l.miss_qualified = l.miss_qualified.saturating_add(1);
                    }
                    l.last_miss_hint = if qualified { "def-qual" } else { "def-bare" }.to_string();
                }
            }
            TelemetryKind::Refs { found, qualified } => {
                l.cmd_refs = l.cmd_refs.saturating_add(1);
                if !found {
                    was_miss = true;
                    l.miss_refs = l.miss_refs.saturating_add(1);
                    if qualified {
                        l.miss_qualified = l.miss_qualified.saturating_add(1);
                    }
                    l.last_miss_hint =
                        if qualified { "refs-qual" } else { "refs-bare" }.to_string();
                }
            }
            TelemetryKind::Impact { found } => {
                l.cmd_impact = l.cmd_impact.saturating_add(1);
                if !found {
                    was_miss = true;
                    l.miss_impact = l.miss_impact.saturating_add(1);
                    l.last_miss_hint = "impact-miss".to_string();
                }
            }
            TelemetryKind::Slice { found, miss } => {
                l.cmd_slice = l.cmd_slice.saturating_add(1);
                if !found {
                    was_miss = true;
                    l.miss_slice = l.miss_slice.saturating_add(1);
                    if let Some(mk) = miss {
                        match mk {
                            SliceMissKind::MissingFile => {
                                l.miss_slice_file = l.miss_slice_file.saturating_add(1);
                            }
                            SliceMissKind::MissingSymInFile => {
                                l.miss_slice_sym = l.miss_slice_sym.saturating_add(1);
                            }
                            SliceMissKind::BareSym => {
                                l.miss_slice_bare = l.miss_slice_bare.saturating_add(1);
                            }
                            SliceMissKind::OutOfBoundsLine => {
                                l.miss_slice_line = l.miss_slice_line.saturating_add(1);
                            }
                        }
                        l.last_miss_hint = mk.hint_tag().to_string();
                    } else {
                        l.miss_slice_bare = l.miss_slice_bare.saturating_add(1);
                        l.last_miss_hint = "slice-bare-sym".to_string();
                    }
                }
            }
            TelemetryKind::CliError { .. } => {}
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
        if was_miss {
            l.queries_since_miss = 0;
        } else {
            l.queries_since_miss = l.queries_since_miss.saturating_add(1);
        }
    }

    // Fixed-width in-place positional write (`pwrite` / `WriteFile` at offset 0) with zero
    // temp-file churn and zero `fdatasync` journal stalls on the sub-millisecond query path.
    let padded = format_ledger_json_inner(&l, Some(STATS_PADDED_BYTES));
    if sys::write_all_at_file(&sf, padded.as_bytes(), 0).is_ok() {
        if raw.len() != padded.len() {
            let _ = sf.set_len(padded.len() as u64);
        }
    } else {
        drop(sf);
        let _ = write_ledger_unlocked(dir, &l);
        drop(guard);
        return;
    }
    drop(sf);
    drop(guard);
}
