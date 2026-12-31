//! Diagnostics (`--doctor`, `--verify`, `--bench`) and idempotent, reversible coding-agent harness
//! wiring (`--audit-agents [--fix]`, `--unwire-agents`) across Claude Code, Codex, Cursor,
//! Grok Build, Antigravity, OpenCode, Aider, and Raptor.

use std::{
    fmt::Write as _,
    fs, io,
    io::Write as _,
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{
    companions::detect_companions,
    index::{cache_paths_for_in, open_or_build_index, prune_cache_dir},
    query::{OutlineOpts, run_def, run_outline},
    self_update::doctor_autoupdate_summary,
    simd::active_simd_label,
    stats::load_ledger,
    sys::{self, json_escape_into},
};

pub(crate) const EMBEDDED_SKILL_MD: &str = include_str!("../skills/zenmap/SKILL.md");

const FENCE_BEGIN: &str = "<!-- zenmap:begin";
const FENCE_BEGIN_APPENDED: &str = "<!-- zenmap:begin -->";
const FENCE_BEGIN_CREATED: &str = "<!-- zenmap:begin created -->";
const FENCE_END: &str = "<!-- zenmap:end -->";

const FENCED_RULE_BODY: &str = "\
## ZenMap (`zmap`) — Code Intelligence First
Prefer `zmap` (`outline --budget 1500`, `def <sym>`, `refs <sym>`, `impact <sym>`, `slice <file:sym>`) before broad `rg` symbol hunts or whole-file reads.
<!-- zenmap:end -->\n";

const CURSOR_MDC_FRONTMATTER: &str = "\
---
description: Use ZenMap (zmap) for sub-5ms symbol definitions, call-graph refs, blast-radius impact, and surgical code slices
alwaysApply: true
---
";

const CURSOR_MDC_RULE_BODY: &str = "\
Before running broad text searches for symbol definitions/callers or reading large source files end-to-end, run `zmap`:
- `zmap outline [dir] --budget 1500` — PageRank-ranked repository architecture map
- `zmap def <symbol>` — exact definition location & signature
- `zmap refs <symbol> [--callers] [--no-tests]` — real callers & implementations without comment/string noise
- `zmap impact <symbol_or_file> [--git-diff]` — transitive blast radius & affected tests
- `zmap slice <file:symbol>` — surgical declaration + body + helper stubs
<!-- zenmap:end -->
";

#[derive(Clone, Debug)]
pub(crate) struct HarnessAudit {
    pub harness: &'static str,
    pub detected: bool,
    pub wired: bool,
    pub skill_path: PathBuf,
    pub doc_path: Option<PathBuf>,
}

fn resolve_target_home(explicit_home: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(h) = explicit_home {
        return Ok(h.to_path_buf());
    }
    if let Ok(ov) = std::env::var("ZMAP_AGENT_HOME")
        && !ov.is_empty()
    {
        return Ok(PathBuf::from(ov));
    }
    sys::user_home_dir().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME not set"))
}

#[inline]
fn is_fence_header_line(rest: &str) -> Option<(usize, bool)> {
    for (hdr, created) in [(FENCE_BEGIN_CREATED, true), (FENCE_BEGIN_APPENDED, false)] {
        if let Some(after_raw) = rest.strip_prefix(hdr) {
            let ws_len = after_raw.len() - after_raw.trim_start_matches([' ', '\t']).len();
            let after = &after_raw[ws_len..];
            if after.starts_with('\n') || after.starts_with("\r\n") {
                return Some((hdr.len() + ws_len, created));
            }
        }
    }
    None
}

#[inline]
fn end_fence_line_advance(after_end_raw: &str) -> Option<usize> {
    let ws_len = after_end_raw.len() - after_end_raw.trim_start_matches([' ', '\t']).len();
    let after = &after_end_raw[ws_len..];
    if after.is_empty() {
        Some(ws_len)
    } else if after.starts_with("\r\n") {
        Some(ws_len + 2)
    } else if after.starts_with('\n') {
        Some(ws_len + 1)
    } else {
        None
    }
}

fn find_fence_bounds(s: &str) -> Option<(usize, usize, bool)> {
    let bytes = s.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel_b) = s[search_from..].find(FENCE_BEGIN) {
        let b = search_from + rel_b;
        let at_line_start = b == 0 || bytes[b - 1] == b'\n';
        let Some((hdr_len, created)) =
            (if at_line_start { is_fence_header_line(&s[b..]) } else { None })
        else {
            search_from = b + FENCE_BEGIN.len();
            continue;
        };
        let mut end_search = b + hdr_len;
        let mut matched_end = None;
        while let Some(rel_e) = s[end_search..].find(FENCE_END) {
            let e = end_search + rel_e;
            if (e == 0 || bytes[e - 1] == b'\n')
                && end_fence_line_advance(&s[e + FENCE_END.len()..]).is_some()
            {
                matched_end = Some(e);
                break;
            }
            end_search = e + FENCE_END.len();
        }
        let e = matched_end?;
        let inner = &s[b + hdr_len..e];
        let mut nested_pos = 0usize;
        let mut has_nested_begin = false;
        while let Some(nb) = inner[nested_pos..].find(FENCE_BEGIN) {
            let idx = nested_pos + nb;
            if (idx == 0 || inner.as_bytes()[idx - 1] == b'\n')
                && is_fence_header_line(&inner[idx..]).is_some()
            {
                has_nested_begin = true;
                break;
            }
            nested_pos = idx + FENCE_BEGIN.len();
        }
        if has_nested_begin {
            search_from = b + hdr_len;
            continue;
        }
        return Some((b, e, created));
    }
    None
}

fn has_fenced_block(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|s| find_fence_bounds(&s).is_some())
}

fn has_multiple_hardlinks(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).is_ok_and(|m| m.nlink() > 1)
    }
    #[cfg(windows)]
    {
        use std::{ffi::c_void, os::windows::io::AsRawHandle};
        #[repr(C)]
        #[derive(Default)]
        #[allow(dead_code)]
        struct WinFileTime {
            lo: u32,
            hi: u32,
        }
        #[repr(C)]
        #[derive(Default)]
        #[allow(dead_code)]
        struct ByHandleFileInformation {
            dw_file_attributes: u32,
            ft_creation_time: WinFileTime,
            ft_last_access_time: WinFileTime,
            ft_last_write_time: WinFileTime,
            dw_volume_serial_number: u32,
            n_file_size_high: u32,
            n_file_size_low: u32,
            n_number_of_links: u32,
            n_file_index_high: u32,
            n_file_index_low: u32,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFileInformationByHandle(
                h_file: *mut c_void,
                lp_file_information: *mut ByHandleFileInformation,
            ) -> i32;
        }
        let Ok(file) = fs::File::open(path) else { return false };
        let mut info = ByHandleFileInformation::default();
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        ok != 0 && info.n_number_of_links > 1
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

pub(crate) fn write_preserving_hardlinks(
    path: &Path,
    existing: Option<&str>,
    contents: &str,
) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let resolved = if path.exists() {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()).join(name)
    } else {
        path.to_path_buf()
    };

    if let Some(orig) = existing.filter(|_| has_multiple_hardlinks(&resolved)) {
        let (mut bf, bak) = sys::open_private_temp(&resolved, "bak")?;
        bf.write_all(orig.as_bytes())?;
        bf.flush()?;
        drop(bf);
        match fs::write(&resolved, contents) {
            Ok(()) => {
                let _ = fs::remove_file(&bak);
                Ok(())
            }
            Err(e) => {
                if fs::write(&resolved, orig).is_ok() {
                    let _ = fs::remove_file(&bak);
                }
                Err(e)
            }
        }
    } else {
        let (mut tf, tmp) = sys::open_private_temp(&resolved, "new")?;
        #[cfg(unix)]
        let _ = fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644));
        if let Err(e) = tf.write_all(contents.as_bytes()).and_then(|()| tf.flush()) {
            drop(tf);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        drop(tf);
        sys::atomic_replace_file(&tmp, &resolved).inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
    }
}

fn upsert_fenced_block_body(path: &Path, body: &str, create_prefix: &str) -> io::Result<()> {
    let file_existed = path.exists();
    let existing = if file_existed { fs::read_to_string(path)? } else { String::new() };
    let updated = if let Some((b, e, created)) = find_fence_bounds(&existing) {
        let hdr = if created { FENCE_BEGIN_CREATED } else { FENCE_BEGIN_APPENDED };
        let after = e
            + FENCE_END.len()
            + end_fence_line_advance(&existing[e + FENCE_END.len()..]).unwrap_or(0);
        format!("{}{hdr}\n{body}{}", &existing[..b], &existing[after..])
    } else if !file_existed {
        format!("{create_prefix}{FENCE_BEGIN_CREATED}\n{body}")
    } else if existing.is_empty() {
        format!("{create_prefix}{FENCE_BEGIN_APPENDED}\n{body}")
    } else {
        format!("{existing}\n{FENCE_BEGIN_APPENDED}\n{body}")
    };
    if !file_existed || updated != existing {
        write_preserving_hardlinks(path, file_existed.then_some(existing.as_str()), &updated)?;
    }
    Ok(())
}

fn remove_fenced_block_ext(path: &Path, strip_prefix_if_created: &str) -> io::Result<bool> {
    let Ok(existing) = fs::read_to_string(path) else { return Ok(false) };
    let Some((b, e, created)) = find_fence_bounds(&existing) else { return Ok(false) };
    let before = &existing[..b];
    let after_pos =
        e + FENCE_END.len() + end_fence_line_advance(&existing[e + FENCE_END.len()..]).unwrap_or(0);
    let after = &existing[after_pos..];
    let cleaned = if after.is_empty() {
        before
            .strip_suffix("\r\n")
            .or_else(|| before.strip_suffix('\n'))
            .unwrap_or(before)
            .to_string()
    } else if before.is_empty() {
        after.to_string()
    } else {
        format!("{before}{after}")
    };
    let is_solely_zenmap = created
        && (cleaned.is_empty()
            || (!strip_prefix_if_created.is_empty()
                && cleaned.trim() == strip_prefix_if_created.trim()));
    if is_solely_zenmap {
        fs::remove_file(path)?;
    } else {
        write_preserving_hardlinks(path, Some(&existing), &cleaned)?;
    }
    Ok(true)
}

fn delegates_to_canonical_grok_agents(home: &Path, doc_path: &Path) -> bool {
    let grok_agents = home.join(".grok/AGENTS.md");
    if !grok_agents.is_file() || !doc_path.is_file() {
        return false;
    }
    if let (Ok(gc), Ok(dc)) = (fs::canonicalize(&grok_agents), fs::canonicalize(doc_path)) {
        if gc == dc {
            return true;
        }
        if let (Ok(gm), Ok(dm)) = (sys::stat_nofollow(&gc), sys::stat_nofollow(&dc))
            && gm.dev != 0
            && gm.ino != 0
            && gm.dev == dm.dev
            && gm.ino == dm.ino
        {
            return true;
        }
    }
    fs::read_to_string(doc_path).is_ok_and(|s| {
        let t = s.trim();
        t.starts_with('@') && !t.contains('\n') && t.ends_with("/.grok/AGENTS.md")
    })
}

pub(crate) fn collect_harness_audits(home: &Path) -> Vec<HarnessAudit> {
    let specs: &[(&str, &str, &str, Option<&str>)] = &[
        ("Claude Code", ".claude", ".claude/skills/zenmap/SKILL.md", Some(".claude/CLAUDE.md")),
        ("Codex", ".codex", ".codex/skills/zenmap/SKILL.md", Some(".codex/AGENTS.md")),
        ("Cursor", ".cursor", ".cursor/skills/zenmap/SKILL.md", Some(".cursor/rules/zenmap.mdc")),
        ("Grok Build", ".grok", ".grok/skills/zenmap/SKILL.md", None),
        ("Antigravity", ".gemini", ".gemini/antigravity/skills/zenmap/SKILL.md", None),
        ("OpenCode", ".config/opencode", ".config/opencode/skills/zenmap/SKILL.md", None),
        ("Aider", ".aider", ".aider/skills/zenmap/SKILL.md", None),
        ("Raptor", ".raptor", ".raptor/skills/zenmap/SKILL.md", None),
    ];

    specs
        .iter()
        .map(|&(harness, detect_rel, skill_rel, doc_rel)| {
            let detected = home.join(detect_rel).exists()
                || (harness == "Aider" && home.join(".aider.conf.yml").exists());
            let skill_path = home.join(skill_rel);
            let doc_path = doc_rel
                .map(|r| home.join(r))
                .filter(|dp| !delegates_to_canonical_grok_agents(home, dp));
            let wired = detected
                && skill_path.is_file()
                && doc_path.as_deref().is_none_or(has_fenced_block);
            HarnessAudit { harness, detected, wired, skill_path, doc_path }
        })
        .collect()
}

pub(crate) fn run_audit_agents(
    explicit_home: Option<&Path>,
    fix: bool,
    shims: bool,
    json: bool,
) -> io::Result<String> {
    let home = resolve_target_home(explicit_home)?;
    let mut audits = collect_harness_audits(&home);
    let mut wired_shims: Vec<String> = Vec::new();

    if fix {
        for a in &audits {
            if !a.detected {
                continue;
            }
            let existing_skill = fs::read(&a.skill_path).ok();
            if existing_skill.as_deref() != Some(EMBEDDED_SKILL_MD.as_bytes()) {
                let existing_str =
                    existing_skill.as_deref().and_then(|b| std::str::from_utf8(b).ok());
                write_preserving_hardlinks(&a.skill_path, existing_str, EMBEDDED_SKILL_MD)?;
            }
            if let Some(dp) = &a.doc_path {
                if dp.extension().and_then(|e| e.to_str()) == Some("mdc") {
                    upsert_fenced_block_body(dp, CURSOR_MDC_RULE_BODY, CURSOR_MDC_FRONTMATTER)?;
                } else {
                    upsert_fenced_block_body(dp, FENCED_RULE_BODY, "")?;
                }
            }
        }
        audits = collect_harness_audits(&home);
    }
    if shims && let Some(shim_dir) = crate::wrapper::default_shim_dir(explicit_home) {
        wired_shims = crate::wrapper::wire_tool_shims(&shim_dir)?;
    }

    if json {
        let mut s = String::from("{\"harnesses\":[");
        for (i, a) in audits.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str("{\"name\":\"");
            json_escape_into(a.harness, &mut s);
            let _ =
                write!(s, "\",\"detected\":{},\"wired\":{},\"skill_path\":\"", a.detected, a.wired);
            json_escape_into(&a.skill_path.to_string_lossy(), &mut s);
            s.push_str("\"}");
        }
        s.push_str("],\"shims\":[");
        for (i, sh) in wired_shims.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push('"');
            json_escape_into(sh, &mut s);
            s.push('"');
        }
        s.push_str("]}\n");
        return Ok(s);
    }

    let tty = io::IsTerminal::is_terminal(&io::stdout());
    let mut out = String::with_capacity(640);
    let _ = writeln!(
        out,
        "ZenMap Agent Harness Audit (home: {}):",
        sys::sanitize_tty_str(&home.to_string_lossy(), tty)
    );
    for a in &audits {
        let state = if !a.detected {
            "not installed (skipped)"
        } else if a.wired {
            "wired"
        } else {
            "unwired (run `zmap --audit-agents --fix`)"
        };
        let _ = writeln!(
            out,
            "  {:<14} {:<26} {}",
            a.harness,
            state,
            sys::sanitize_tty_str(&a.skill_path.to_string_lossy(), tty)
        );
    }
    if !wired_shims.is_empty()
        && let Some(shim_dir) = crate::wrapper::default_shim_dir(explicit_home)
    {
        let _ = writeln!(
            out,
            "  Tool wrappers  wired ({}) in {}",
            wired_shims.join(", "),
            sys::sanitize_tty_str(&shim_dir.to_string_lossy(), tty)
        );
    }
    Ok(out)
}

pub(crate) fn run_unwire_agents(explicit_home: Option<&Path>) -> io::Result<String> {
    let home = resolve_target_home(explicit_home)?;
    let audits = collect_harness_audits(&home);
    let mut removed = 0usize;

    for a in &audits {
        if a.skill_path.is_file() {
            fs::remove_file(&a.skill_path)?;
            if let Some(parent) = a.skill_path.parent() {
                let _ = fs::remove_dir(parent);
            }
            removed += 1;
        }
        if let Some(dp) = &a.doc_path {
            let pfx = if dp.extension().and_then(|e| e.to_str()) == Some("mdc") {
                CURSOR_MDC_FRONTMATTER
            } else {
                ""
            };
            if remove_fenced_block_ext(dp, pfx)? {
                removed += 1;
            }
        }
    }
    for rel in [".claude/CLAUDE.md", ".codex/AGENTS.md"] {
        if remove_fenced_block_ext(&home.join(rel), "")? {
            removed += 1;
        }
    }
    if let Some(shim_dir) = crate::wrapper::default_shim_dir(explicit_home) {
        removed += crate::wrapper::unwire_tool_shims(&shim_dir)?;
    }
    let tty = io::IsTerminal::is_terminal(&io::stdout());
    Ok(format!(
        "Unwired ZenMap from {removed} agent artifact(s) under {}.\n",
        sys::sanitize_tty_str(&home.to_string_lossy(), tty)
    ))
}

// ==================== DOCTOR & VERIFY & BENCH ====================

pub(crate) fn run_doctor(cwd: &Path, json: bool) -> io::Result<String> {
    let cache_dir = sys::ensure_cache_root()?;
    let cache_sum = prune_cache_dir(&cache_dir, crate::index::CachePruneMode::StatusOnly)?;
    let simd = active_simd_label();
    let ledger = load_ledger();
    let companions = detect_companions();
    let harnesses = sys::user_home_dir().as_deref().map(collect_harness_audits).unwrap_or_default();
    let wired_cnt = harnesses.iter().filter(|h| h.wired).count();
    let det_cnt = harnesses.iter().filter(|h| h.detected).count();
    let self_exe = std::env::current_exe().unwrap_or_default();
    let self_exe = fs::canonicalize(&self_exe).unwrap_or(self_exe);
    let (auto_on, auto_desc) = doctor_autoupdate_summary(&self_exe);

    if json {
        let mut out = String::with_capacity(640);
        let _ = write!(
            out,
            "{{\"version\":\"{}\",\"simd\":\"{simd}\",\"cache_dir\":\"",
            env!("CARGO_PKG_VERSION")
        );
        json_escape_into(&cache_dir.to_string_lossy(), &mut out);
        let _ = write!(
            out,
            "\",\"cache_files\":{},\"cache_bytes\":{},\"auto_update\":{auto_on},\"auto_update_status\":\"",
            cache_sum.files, cache_sum.total_bytes
        );
        json_escape_into(&auto_desc, &mut out);
        let _ = write!(
            out,
            "\",\"telemetry\":{},\"agents_wired\":{wired_cnt},\"agents_detected\":{det_cnt},\"companions\":[",
            ledger.telemetry_enabled
        );
        for (i, c) in companions.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":\"");
            json_escape_into(c.name, &mut out);
            let _ = write!(out, "\",\"installed\":{},\"path\":\"", c.path.is_some());
            if let Some(p) = &c.path {
                json_escape_into(&p.to_string_lossy(), &mut out);
            }
            out.push_str("\"}");
        }
        out.push_str("]}\n");
        return Ok(out);
    }

    let tty = io::IsTerminal::is_terminal(&io::stdout());
    let mut out = String::with_capacity(640);
    let _ = writeln!(out, "zmap {} — ZenMap Doctor", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  SIMD kernel    : {simd}");
    let _ = writeln!(
        out,
        "  Private cache  : {} ({} files, {:.2} MiB / 512 MiB cap)",
        sys::sanitize_tty_str(&cache_dir.to_string_lossy(), tty),
        cache_sum.files,
        (cache_sum.total_bytes as f64) / (1024.0 * 1024.0)
    );
    let _ = writeln!(out, "  Auto-update    : {}", sys::sanitize_tty_str(&auto_desc, tty));
    let _ = writeln!(
        out,
        "  Local telemetry: {}",
        if ledger.telemetry_enabled { "on (redacted local counters)" } else { "off (default)" }
    );
    let _ = writeln!(out, "  Agent wiring   : {wired_cnt}/{det_cnt} detected harnesses wired");
    if let Some(shim_dir) = crate::wrapper::default_shim_dir(None) {
        let active = crate::wrapper::active_shims_in_dir(&shim_dir);
        let label = if active.is_empty() {
            "none (run `zmap --audit-agents --fix --shims`)".to_string()
        } else {
            active.join(", ")
        };
        let _ = writeln!(out, "  Tool wrappers  : {label}");
    }
    out.push_str("  Companions     :\n");
    for c in &companions {
        if let Some(p) = &c.path {
            let _ = writeln!(
                out,
                "    [ok] {:<16} {} ({})",
                c.name,
                sys::sanitize_tty_str(&p.to_string_lossy(), tty),
                sys::sanitize_tty_str(&c.version_line, tty)
            );
        } else {
            let _ = writeln!(out, "    [--] {:<16} not found (optional)", c.name);
        }
    }
    if let Ok(ws) = crate::git::discover_workspace(cwd)
        && !sys::is_umbrella_dir(&ws.root)
        && let Ok(cp) = cache_paths_for_in(&ws, None)
    {
        let _ = writeln!(
            out,
            "  Current repo   : {} (index cached: {})",
            sys::sanitize_tty_str(&ws.root.to_string_lossy(), tty),
            cp.index_path.is_file()
        );
    }
    Ok(out)
}

pub(crate) fn run_verify(cwd: &Path, json: bool) -> io::Result<(String, bool)> {
    let t0 = Instant::now();
    let opened = open_or_build_index(cwd, false)?;
    let pages = match opened.index.verify_all_pages() {
        Ok(p) => p,
        Err(e) => {
            if json {
                let mut msg = String::from("{\"ok\":false,\"error\":\"");
                json_escape_into(&format!("{e:?}"), &mut msg);
                msg.push_str("\"}\n");
                return Ok((msg, false));
            }
            return Ok((format!("FAIL: ZMAPIDX1 MAC verification error: {e:?}\n"), false));
        }
    };
    let us = t0.elapsed().as_micros() as u64;
    if json {
        let mut out = String::from("{\"ok\":true,\"workspace\":\"");
        json_escape_into(&opened.ws.root.to_string_lossy(), &mut out);
        let _ = writeln!(
            out,
            "\",\"files\":{},\"symbols\":{},\"refs\":{},\"verified_pages\":{pages},\"elapsed_us\":{us}}}",
            opened.index.file_count(),
            opened.index.sym_count(),
            opened.index.ref_count()
        );
        return Ok((out, true));
    }
    let tty = io::IsTerminal::is_terminal(&io::stdout());
    Ok((
        format!(
            "OK: verified {pages} 4-KiB NH-SipHash MAC pages ({} files, {} symbols, {} refs) in {:.2} ms [{}]\n",
            opened.index.file_count(),
            opened.index.sym_count(),
            opened.index.ref_count(),
            (us as f64) / 1000.0,
            sys::sanitize_tty_str(&opened.index_path.to_string_lossy(), tty)
        ),
        true,
    ))
}

pub(crate) fn run_bench(cwd: &Path, json: bool) -> io::Result<String> {
    let t_cold = Instant::now();
    let cold = open_or_build_index(cwd, true)?;
    let cold_us = t_cold.elapsed().as_micros() as u64;

    let sample_sym = cold
        .index
        .sym(0)
        .ok()
        .and_then(|s| cold.index.str_span(s.name).ok())
        .unwrap_or("main")
        .to_string();

    let mut outline_samples = [0u64; 5];
    let mut def_samples = [0u64; 5];
    let o_opts = OutlineOpts {
        scope_rel: String::new(),
        max_depth: None,
        exported_only: true,
        token_budget: Some(1500),
        json: false,
    };
    for idx in 0..5 {
        let t1 = Instant::now();
        let warm1 = open_or_build_index(cwd, false)?;
        let _ = std::hint::black_box(run_outline(&warm1.ws, &warm1.index, &o_opts, false));
        outline_samples[idx] = t1.elapsed().as_micros() as u64;

        let t2 = Instant::now();
        let warm2 = open_or_build_index(cwd, false)?;
        let _ = std::hint::black_box(run_def(&warm2.index, &sample_sym, false, false));
        def_samples[idx] = t2.elapsed().as_micros() as u64;
    }
    outline_samples.sort_unstable();
    def_samples.sort_unstable();
    let med_outline_us = outline_samples[2];
    let med_def_us = def_samples[2];
    let rss_kib = sys::current_peak_rss_kib();

    if json {
        let mut out = String::from("{\"workspace\":\"");
        json_escape_into(&cold.ws.root.to_string_lossy(), &mut out);
        let _ = writeln!(
            out,
            "\",\"files\":{},\"symbols\":{},\"refs\":{},\"cold_build_us\":{cold_us},\"warm_outline_median_us\":{med_outline_us},\"warm_def_median_us\":{med_def_us},\"peak_rss_kib\":{rss_kib}}}",
            cold.index.file_count(),
            cold.index.sym_count(),
            cold.index.ref_count()
        );
        return Ok(out);
    }

    let tty = io::IsTerminal::is_terminal(&io::stdout());
    Ok(format!(
        "ZenMap Benchmark ({})\n  Indexed      : {} files, {} symbols, {} references\n  Cold build   : {:.2} ms\n  Warm outline : {:.2} ms (median of 5, --budget 1500)\n  Warm def     : {:.2} ms (median of 5, symbol '{}')\n  Peak RSS     : {:.2} MiB\n",
        sys::sanitize_tty_str(&cold.ws.root.to_string_lossy(), tty),
        cold.index.file_count(),
        cold.index.sym_count(),
        cold.index.ref_count(),
        (cold_us as f64) / 1000.0,
        (med_outline_us as f64) / 1000.0,
        (med_def_us as f64) / 1000.0,
        sys::sanitize_tty_str(&sample_sym, tty),
        (rss_kib as f64) / 1024.0
    ))
}
