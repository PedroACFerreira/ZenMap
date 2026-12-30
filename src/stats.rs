//! Opt-in, local-only, redacted performance and token-savings ledger (`--telemetry`, `--stats`).
//!
//! Disabled by default. Never makes network calls and never records file paths, repo names, or
//! symbol identifiers — only aggregate integer counters inside `0600` `~/.cache/zmap/v1/stats.json`.

use std::{fmt::Write as _, fs, io};

use crate::sys;

#[derive(Clone, Debug, Default)]
pub struct StatsLedger {
    pub telemetry_enabled: bool,
    pub total_queries: u64,
    pub warm_hits: u64,
    pub cold_builds: u64,
    pub worktree_pool_hits: u64,
    pub est_tokens_emitted: u64,
    pub est_tokens_saved: u64,
    pub total_elapsed_us: u64,
}

fn parse_u64_field(json: &str, key: &str) -> u64 {
    let pat = format!("\"{key}\":");
    let Some(pos) = json.find(&pat) else { return 0 };
    let rest = json[pos + pat.len()..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().unwrap_or(0)
}

fn parse_bool_field(json: &str, key: &str) -> bool {
    let pat = format!("\"{key}\":");
    let Some(pos) = json.find(&pat) else { return false };
    json[pos + pat.len()..].trim_start().starts_with("true")
}

fn load_ledger_from_dir(dir: &std::path::Path) -> StatsLedger {
    let p = dir.join("stats.json");
    let Ok((mut f, m)) = sys::open_private_cache_readonly(&p) else {
        return StatsLedger::default();
    };
    if m.size == 0 || m.size > 65_536 {
        return StatsLedger::default();
    }
    let mut raw = String::with_capacity(m.size as usize);
    use std::io::Read;
    if f.read_to_string(&mut raw).is_err() {
        return StatsLedger::default();
    }
    StatsLedger {
        telemetry_enabled: parse_bool_field(&raw, "telemetry_enabled"),
        total_queries: parse_u64_field(&raw, "total_queries"),
        warm_hits: parse_u64_field(&raw, "warm_hits"),
        cold_builds: parse_u64_field(&raw, "cold_builds"),
        worktree_pool_hits: parse_u64_field(&raw, "worktree_pool_hits"),
        est_tokens_emitted: parse_u64_field(&raw, "est_tokens_emitted"),
        est_tokens_saved: parse_u64_field(&raw, "est_tokens_saved"),
        total_elapsed_us: parse_u64_field(&raw, "total_elapsed_us"),
    }
}

pub fn load_ledger() -> StatsLedger {
    let Some(dir) = sys::cache_root_dir() else {
        return StatsLedger::default();
    };
    load_ledger_from_dir(&dir)
}

fn write_ledger_unlocked(
    dir: &std::path::Path,
    l: &StatsLedger,
    durable_sync: bool,
) -> io::Result<()> {
    let (mut f, tmp) = sys::create_private_temp_file(dir, "stats")?;
    let mut s = String::with_capacity(320);
    let _ = writeln!(
        s,
        "{{\n  \"telemetry_enabled\": {},\n  \"total_queries\": {},\n  \"warm_hits\": {},\n  \"cold_builds\": {},\n  \"worktree_pool_hits\": {},\n  \"est_tokens_emitted\": {},\n  \"est_tokens_saved\": {},\n  \"total_elapsed_us\": {}\n}}",
        l.telemetry_enabled,
        l.total_queries,
        l.warm_hits,
        l.cold_builds,
        l.worktree_pool_hits,
        l.est_tokens_emitted,
        l.est_tokens_saved,
        l.total_elapsed_us
    );
    use std::io::Write;
    let write_res = (|| -> io::Result<()> {
        f.write_all(s.as_bytes())?;
        if durable_sync {
            f.sync_data()?;
        }
        Ok(())
    })();
    // Always close handle BEFORE `atomic_replace_file` so Windows rename never hits sharing violation!
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sys::atomic_replace_file(&tmp, &dir.join("stats.json")).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

pub fn save_ledger(l: &StatsLedger) -> io::Result<()> {
    let dir = sys::ensure_cache_root()?;
    let lock_path = dir.join("stats.lock");
    let _guard = sys::acquire_exclusive_lock(&lock_path)?;
    write_ledger_unlocked(&dir, l, true)
}

pub fn set_telemetry(enabled: bool) -> io::Result<StatsLedger> {
    let dir = sys::ensure_cache_root()?;
    let lock_path = dir.join("stats.lock");
    let _guard = sys::acquire_exclusive_lock(&lock_path)?;
    let mut l = load_ledger_from_dir(&dir);
    l.telemetry_enabled = enabled;
    write_ledger_unlocked(&dir, &l, true)?;
    Ok(l)
}

pub fn clear_stats() -> io::Result<()> {
    let dir = sys::ensure_cache_root()?;
    let lock_path = dir.join("stats.lock");
    let _guard = sys::acquire_exclusive_lock(&lock_path)?;
    let prev = load_ledger_from_dir(&dir);
    let l = StatsLedger { telemetry_enabled: prev.telemetry_enabled, ..Default::default() };
    write_ledger_unlocked(&dir, &l, true)
}

pub fn maybe_record_query(
    rebuilt: bool,
    pool_hits: usize,
    emitted_bytes: usize,
    est_raw_repo_bytes: usize,
    elapsed_us: u64,
) {
    let Some(dir) = sys::cache_root_dir() else {
        return;
    };
    let stats_path = dir.join("stats.json");
    if !sys::stat_nofollow(&stats_path).is_ok_and(|m| m.is_reg) {
        return;
    }
    let pre = load_ledger_from_dir(&dir);
    if !pre.telemetry_enabled {
        return;
    }
    let lock_path = dir.join("stats.lock");
    let Ok(guard) = sys::open_private_rw(&lock_path, false) else {
        return;
    };
    // Non-blocking lock in hot query path so 500-agent swarms with `--telemetry on` NEVER stall on `stats.lock`!
    if sys::try_lock_exclusive(&guard).is_err() {
        return;
    }
    let mut l = load_ledger_from_dir(&dir);
    if !l.telemetry_enabled {
        return;
    }
    l.total_queries = l.total_queries.saturating_add(1);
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

    // Zero-inode-churn in-place update on `stats.json` (single <= 384B `pwrite` + `set_len`, zero temp files!)
    if let Ok(sf) = sys::open_private_rw(&stats_path, false) {
        let mut s = String::with_capacity(384);
        let _ = writeln!(
            s,
            "{{\n  \"telemetry_enabled\": {},\n  \"total_queries\": {},\n  \"warm_hits\": {},\n  \"cold_builds\": {},\n  \"worktree_pool_hits\": {},\n  \"est_tokens_emitted\": {},\n  \"est_tokens_saved\": {},\n  \"total_elapsed_us\": {}\n}}",
            l.telemetry_enabled,
            l.total_queries,
            l.warm_hits,
            l.cold_builds,
            l.worktree_pool_hits,
            l.est_tokens_emitted,
            l.est_tokens_saved,
            l.total_elapsed_us
        );
        if sys::write_all_at_file(&sf, s.as_bytes(), 0).is_ok() {
            let _ = sf.set_len(s.len() as u64);
        }
    }
}
