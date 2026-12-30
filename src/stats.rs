//! Opt-in, local-only, redacted performance and token-savings ledger (`--telemetry`, `--stats`).
//!
//! Disabled by default. Never makes network calls and never records file paths, repo names, or
//! symbol identifiers — only aggregate integer counters inside `0600` `~/.cache/zmap/v1/stats.json`.

use std::{fmt::Write as _, fs, io, io::Read as _, io::Write as _, path::Path};

use crate::sys;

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

fn format_ledger_json(l: &StatsLedger) -> String {
    let mut s = String::with_capacity(360);
    let _ = writeln!(
        s,
        "{{\n  \"telemetry_enabled\": {},\n  \"total_queries\": {},\n  \"shim_queries\": {},\n  \"warm_hits\": {},\n  \"cold_builds\": {},\n  \"worktree_pool_hits\": {},\n  \"est_tokens_emitted\": {},\n  \"est_tokens_saved\": {},\n  \"total_elapsed_us\": {}\n}}",
        l.telemetry_enabled,
        l.total_queries,
        l.shim_queries,
        l.warm_hits,
        l.cold_builds,
        l.worktree_pool_hits,
        l.est_tokens_emitted,
        l.est_tokens_saved,
        l.total_elapsed_us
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

pub(crate) fn maybe_record_query(
    dir: &Path,
    rebuilt: bool,
    pool_hits: usize,
    emitted_bytes: usize,
    est_raw_repo_bytes: usize,
    elapsed_us: u64,
) {
    maybe_record_query_full(
        dir,
        rebuilt,
        pool_hits,
        emitted_bytes,
        est_raw_repo_bytes,
        elapsed_us,
        false,
    );
}

pub(crate) fn maybe_record_shim_query(
    rebuilt: bool,
    pool_hits: usize,
    emitted_bytes: usize,
    est_raw_repo_bytes: usize,
    elapsed_us: u64,
) {
    if let Some(dir) = sys::cache_root_dir() {
        maybe_record_query_full(
            &dir,
            rebuilt,
            pool_hits,
            emitted_bytes,
            est_raw_repo_bytes,
            elapsed_us,
            true,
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
    is_shim: bool,
) {
    let stats_path = dir.join("stats.json");
    if !sys::stat_nofollow(&stats_path).is_ok_and(|m| m.is_reg) {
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
    l.total_queries = l.total_queries.saturating_add(1);
    if is_shim {
        l.shim_queries = l.shim_queries.saturating_add(1);
    }
    if rebuilt {
        l.cold_builds = l.cold_builds.saturating_add(1);
    } else {
        l.warm_hits = l.warm_hits.saturating_add(1);
    }
    l.worktree_pool_hits = l.worktree_pool_hits.saturating_add(pool_hits as u64);
    let emitted_toks = (emitted_bytes / 4).max(1) as u64;
    let raw_toks = (est_raw_repo_bytes / 4) as u64;
    l.est_tokens_emitted = l.est_tokens_emitted.saturating_add(emitted_toks);
    l.est_tokens_saved = l.est_tokens_saved.saturating_add(raw_toks.saturating_sub(emitted_toks));
    l.total_elapsed_us = l.total_elapsed_us.saturating_add(elapsed_us);

    if let Ok(sf) = sys::open_private_rw(&stats_path, false) {
        let s = format_ledger_json(&l);
        if sys::write_all_at_file(&sf, s.as_bytes(), 0).is_ok() {
            let _ = sf.set_len(s.len() as u64);
        }
    }
}
