//! Suite 6: Reversible coding-agent harness wiring (`--audit-agents --fix`, `--unwire-agents`),
//! redacted local-only telemetry (`--telemetry`, `--stats`), `--doctor`, `--verify`, and `--bench`.

use std::{fs, process::Command};

use zenmap::sys::TestScratchDir;

fn zmap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zmap")
}

#[test]
fn agent_wiring_is_selective_idempotent_and_cleanly_reversible() {
    let scratch = TestScratchDir::new("agent_wiring");
    let fake_home = scratch.path().join("home");
    let cache = scratch.path().join("cache");

    // Simulate installed Claude Code, Codex, Cursor, and Grok Build (leave OpenCode/Raptor absent)
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    fs::create_dir_all(fake_home.join(".codex")).unwrap();
    fs::create_dir_all(fake_home.join(".cursor")).unwrap();
    fs::create_dir_all(fake_home.join(".grok")).unwrap();

    // No trailing newline on `CLAUDE.md` — must still round-trip byte-for-byte on `--unwire-agents`!
    let orig_claude_md = "# User Custom Claude Rules\nAlways keep code clean.";
    let orig_grok_md = "# Canonical Grok Rules\nNever touch this file.\n";
    fs::write(fake_home.join(".claude/CLAUDE.md"), orig_claude_md).unwrap();
    fs::write(fake_home.join(".grok/AGENTS.md"), orig_grok_md).unwrap();

    // 1. `--audit-agents --fix` wires detected harnesses without touching absent ones or `.grok/AGENTS.md`
    let fix1 = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["--audit-agents", "--fix", "--home", fake_home.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(fix1.status.success());
    assert!(fake_home.join(".claude/skills/zenmap/SKILL.md").is_file());
    assert!(fake_home.join(".codex/skills/zenmap/SKILL.md").is_file());
    assert!(fake_home.join(".cursor/skills/zenmap/SKILL.md").is_file());
    assert!(fake_home.join(".cursor/rules/zenmap.mdc").is_file());
    assert!(fake_home.join(".grok/skills/zenmap/SKILL.md").is_file());
    assert!(!fake_home.join(".raptor").exists(), "must not litter absent harness dirs");
    assert_eq!(
        fs::read_to_string(fake_home.join(".grok/AGENTS.md")).unwrap(),
        orig_grok_md,
        "must never mutate ~/.grok/AGENTS.md"
    );

    // 2. Second `--audit-agents --fix` is 100% byte-idempotent
    let claude_after_1 = fs::read_to_string(fake_home.join(".claude/CLAUDE.md")).unwrap();
    assert!(claude_after_1.contains("<!-- zenmap:begin -->"));
    let fix2 = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["--audit-agents", "--fix", "--home", fake_home.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(fix2.status.success());
    let claude_after_2 = fs::read_to_string(fake_home.join(".claude/CLAUDE.md")).unwrap();
    assert_eq!(claude_after_1, claude_after_2, "double --fix duplicated fenced block");

    // 3. `--unwire-agents` removes skills + fenced blocks while preserving `orig_claude_md` byte-for-byte!
    let unwire = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["--unwire-agents", "--home", fake_home.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(unwire.status.success());
    assert!(!fake_home.join(".claude/skills/zenmap/SKILL.md").exists());
    assert!(
        !fake_home.join(".codex/AGENTS.md").exists(),
        "freshly created AGENTS.md must be removed on unwire"
    );
    assert!(!fake_home.join(".cursor/rules/zenmap.mdc").exists());
    assert!(!fake_home.join(".grok/skills/zenmap/SKILL.md").exists());
    assert_eq!(fs::read_to_string(fake_home.join(".claude/CLAUDE.md")).unwrap(), orig_claude_md);

    // 4. Pre-existing config WITHOUT trailing newline + user text appended AFTER
    // the fenced block must NOT weld lines when `--unwire-agents` runs!
    fs::write(fake_home.join(".claude/CLAUDE.md"), "# NoTrailingNewline").unwrap();
    assert!(
        Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["--audit-agents", "--fix", "--home", fake_home.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let mut mid = fs::read_to_string(fake_home.join(".claude/CLAUDE.md")).unwrap();
    mid.push_str("\n# UserAppendedAfterFence\n");
    fs::write(fake_home.join(".claude/CLAUDE.md"), &mid).unwrap();
    assert!(
        Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["--unwire-agents", "--home", fake_home.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let after_unwire = fs::read_to_string(fake_home.join(".claude/CLAUDE.md")).unwrap();
    assert!(
        after_unwire.contains("# NoTrailingNewline\n")
            && after_unwire.contains("# UserAppendedAfterFence")
            && !after_unwire.contains("NoTrailingNewline#"),
        "unwire welded lines when original file lacked trailing newline: {after_unwire:?}"
    );

    // 5. CRLF file mentioning `<!-- zenmap:begin` in prose stays idempotent!
    fs::write(fake_home.join(".claude/CLAUDE.md"), "Docs mention <!-- zenmap:begin in prose\r\n")
        .unwrap();
    for _ in 0..2 {
        assert!(
            Command::new(zmap_bin())
                .env("ZMAP_CACHE_DIR", &cache)
                .args(["--audit-agents", "--fix", "--home", fake_home.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
    }
    let crlf_wired = fs::read_to_string(fake_home.join(".claude/CLAUDE.md")).unwrap();
    assert_eq!(
        crlf_wired.matches("<!-- zenmap:end -->").count(),
        1,
        "prose mentioning <!-- zenmap:begin caused duplicate fence blocks: {crlf_wired:?}"
    );
}

#[test]
fn doctor_verify_bench_cache_and_redacted_telemetry_ledger() {
    let scratch = TestScratchDir::new("diag_telemetry");
    let repo = scratch.path().join("secret_repo_alpha");
    let cache = scratch.path().join("cache");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/vault.rs"),
        "pub fn ultra_secret_symbol_name(k: u64) -> u64 { k ^ 42 }\n",
    )
    .unwrap();

    let run = |args: &[&str]| -> String {
        let o = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "args {args:?} failed: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).into_owned()
    };

    // Default telemetry is OFF -> `stats.json` is not created on queries
    let _ = run(&["def", "ultra_secret_symbol_name"]);
    assert!(!cache.join("stats.json").exists(), "telemetry must be strictly opt-in");

    // Opt in -> run warm query -> verify `stats.json` has ZERO repo paths or symbol names
    let _ = run(&["--telemetry", "on"]);
    let _ = run(&["def", "ultra_secret_symbol_name"]);
    let stats_raw = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(!stats_raw.contains("secret_repo_alpha"));
    assert!(!stats_raw.contains("ultra_secret_symbol_name"));
    let stats_json = run(&["--stats", "--json"]);
    assert!(stats_json.contains("\"total_queries\":1"));
    let _ = run(&["--telemetry", "off"]);

    // `--doctor --json`, `--verify --json`, `--bench --json`
    let doc = run(&["--doctor", "--json"]);
    assert!(doc.contains("\"simd\":"));
    let ver = run(&["--verify", "--json"]);
    assert!(ver.contains("\"ok\":true"));
    let ben = run(&["--bench", "--json"]);
    assert!(ben.contains("\"warm_def_median_us\":"));

    // Cache safety: unrelated user files in custom `ZMAP_CACHE_DIR` are NEVER deleted by status/prune/clear,
    // and `--cache status` is 100% read-only even when expired ZenMap `.zmi` files exist!
    let user_note = cache.join("important_user_notes.txt");
    fs::write(&user_note, "never delete me!\n").unwrap();
    let expired_zmi = cache.join("ws_000000000000000000000000.zmi");
    fs::write(&expired_zmi, b"old index").unwrap();
    fs::File::options()
        .write(true)
        .open(&expired_zmi)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000))
        .unwrap();
    let st_out = run(&["--cache", "status", "--json"]);
    assert!(st_out.contains("\"removed_files\":0"), "--cache status must be strictly read-only");
    assert!(expired_zmi.exists(), "--cache status must not unlink expired cache files");
    assert!(user_note.exists());

    let pr_out = run(&["--cache", "prune", "--json"]);
    assert!(pr_out.contains("\"removed_files\":1"));
    assert!(!expired_zmi.exists(), "--cache prune must unlink expired zmap files");
    assert!(user_note.exists(), "--cache prune must NEVER delete non-zmap files");

    let clr = run(&["--cache", "clear"]);
    assert!(clr.contains("removed"));
    assert!(user_note.exists(), "--cache clear must NEVER delete non-zmap files");

    // Near-`u32::MAX` slice line number must fail cleanly without arithmetic overflow panic
    let near_max = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .arg("-C")
        .arg(&repo)
        .args(["slice", "src/vault.rs:4294967290"])
        .output()
        .unwrap();
    assert_eq!(near_max.status.code(), Some(1));

    // RFC-8259 + Trojan-Source JSON escaping & newline-forgery TTY sanitization
    let tricky = "a\x7f\u{0085}\u{061C}\u{202E}\u{2066}b";
    let esc = zenmap::sys::json_escape(tricky);
    assert!(
        esc.contains("\\u007f")
            && esc.contains("\\u0085")
            && esc.contains("\\u061c")
            && esc.contains("\\u202e")
            && esc.contains("\\u2066")
    );
    let forged = "file.rs\nFAKE_LINE:1";
    assert_eq!(zenmap::sys::sanitize_tty_str(forged, true).as_ref(), "file.rs FAKE_LINE:1");

    // Default `~/.cache/zmap/v1` resolution WITHOUT `ZMAP_CACHE_DIR` or `XDG_CACHE_HOME`!
    let fake_home = scratch.path().join("default_home_user");
    fs::create_dir_all(&fake_home).unwrap();
    let def_home_out = Command::new(zmap_bin())
        .env_remove("ZMAP_CACHE_DIR")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("LOCALAPPDATA")
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .arg("-C")
        .arg(&repo)
        .args(["def", "ultra_secret_symbol_name"])
        .output()
        .unwrap();
    assert!(
        def_home_out.status.success(),
        "default ~/.cache/zmap/v1 without ZMAP_CACHE_DIR failed: {}",
        String::from_utf8_lossy(&def_home_out.stderr)
    );
    assert!(fake_home.join(".cache/zmap/v1/zmap.key").exists());

    // `zmap def --bogus ultra_secret_symbol_name` rejects unknown flag with exit code 2
    let bad_def_flag = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .arg("-C")
        .arg(&repo)
        .args(["def", "--bogus-flag", "ultra_secret_symbol_name"])
        .output()
        .unwrap();
    assert_eq!(bad_def_flag.status.code(), Some(2));

    // Non-UTF-8 argv bytes must never panic (`args_os` lossy handling)
    #[cfg(unix)]
    {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};
        let invalid_arg = OsString::from_vec(vec![0xff, 0xfe, b's', b'y', b'm']);
        let non_utf8_out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .arg("-C")
            .arg(&repo)
            .arg("def")
            .arg(invalid_arg)
            .output()
            .unwrap();
        assert_eq!(
            non_utf8_out.status.code(),
            Some(1),
            "non-UTF-8 argv panicked instead of returning exit 1!"
        );

        // GNU Stow / chezmoi symlinked `~/.claude` dotfile directory works with `--audit-agents --fix`
        let stow_home = scratch.path().join("stow_home");
        let dotfiles_claude = scratch.path().join("dotfiles/claude");
        fs::create_dir_all(&stow_home).unwrap();
        fs::create_dir_all(&dotfiles_claude).unwrap();
        std::os::unix::fs::symlink(&dotfiles_claude, stow_home.join(".claude")).unwrap();
        let stow_fix = Command::new(zmap_bin())
            .env("HOME", &stow_home)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["--audit-agents", "--fix"])
            .output()
            .unwrap();
        assert!(
            stow_fix.status.success(),
            "GNU Stow symlinked ~/.claude failed: {}",
            String::from_utf8_lossy(&stow_fix.stderr)
        );
        assert!(dotfiles_claude.join("CLAUDE.md").exists());
        assert!(dotfiles_claude.join("skills/zenmap/SKILL.md").exists());

        // (1) Inline prose / orphan `<!-- zenmap:begin -->` in CLAUDE.md and custom rules in `zenmap.mdc`
        // NEVER get deleted across `--fix` x2 and `--unwire-agents`!
        let preserved_home = scratch.path().join("preserved_home");
        fs::create_dir_all(preserved_home.join(".claude")).unwrap();
        fs::create_dir_all(preserved_home.join(".cursor/rules")).unwrap();
        let claude_orig = "# Rules\nRemove `<!-- zenmap:begin -->` to disable.\n<!-- zenmap:begin -->\n## Critical\nMUST SURVIVE\n";
        fs::write(preserved_home.join(".claude/CLAUDE.md"), claude_orig).unwrap();
        for _ in 0..2 {
            let st = Command::new(zmap_bin())
                .env("HOME", &preserved_home)
                .env("ZMAP_CACHE_DIR", &cache)
                .args(["--audit-agents", "--fix"])
                .status()
                .unwrap();
            assert!(st.success());
        }
        assert!(
            fs::read_to_string(preserved_home.join(".claude/CLAUDE.md"))
                .unwrap()
                .contains("MUST SURVIVE")
        );
        // Append user rule to `zenmap.mdc`, then `--unwire-agents`: user rule & `MUST SURVIVE` remain!
        let mdc_p = preserved_home.join(".cursor/rules/zenmap.mdc");
        let mut mdc_txt = fs::read_to_string(&mdc_p).unwrap();
        mdc_txt.push_str("\n## My Extra Cursor Rule\nKEEP_CURSOR_RULE\n");
        fs::write(&mdc_p, &mdc_txt).unwrap();
        let uw = Command::new(zmap_bin())
            .env("HOME", &preserved_home)
            .env("ZMAP_CACHE_DIR", &cache)
            .arg("--unwire-agents")
            .status()
            .unwrap();
        assert!(uw.success());
        assert_eq!(
            fs::read_to_string(preserved_home.join(".claude/CLAUDE.md")).unwrap(),
            claude_orig
        );
        let mdc_after = fs::read_to_string(&mdc_p).unwrap();
        assert!(mdc_after.contains("KEEP_CURSOR_RULE") && !mdc_after.contains("zenmap:begin"));

        // (2) Hardlinked `~/.codex/AGENTS.md` <-> `~/.grok/AGENTS.md` and `@.../AGENTS.md` `~/.claude/CLAUDE.md`
        // wire `SKILL.md` cleanly WITHOUT mutating canonical `~/.grok/AGENTS.md`!
        let canon_home = scratch.path().join("canon_home");
        fs::create_dir_all(canon_home.join(".grok")).unwrap();
        fs::create_dir_all(canon_home.join(".codex")).unwrap();
        fs::create_dir_all(canon_home.join(".claude")).unwrap();
        let canon_agents = "# Global Canonical Rules\nDO_NOT_MUTATE\n";
        fs::write(canon_home.join(".grok/AGENTS.md"), canon_agents).unwrap();
        fs::hard_link(canon_home.join(".grok/AGENTS.md"), canon_home.join(".codex/AGENTS.md"))
            .unwrap();
        let claude_at = format!("@{}/.grok/AGENTS.md\n", canon_home.display());
        fs::write(canon_home.join(".claude/CLAUDE.md"), &claude_at).unwrap();
        let cf = Command::new(zmap_bin())
            .env("HOME", &canon_home)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["--audit-agents", "--fix"])
            .status()
            .unwrap();
        assert!(cf.success());
        assert_eq!(fs::read_to_string(canon_home.join(".grok/AGENTS.md")).unwrap(), canon_agents);
        assert_eq!(fs::read_to_string(canon_home.join(".claude/CLAUDE.md")).unwrap(), claude_at);
        assert!(canon_home.join(".codex/skills/zenmap/SKILL.md").is_file());
        assert!(canon_home.join(".claude/skills/zenmap/SKILL.md").is_file());

        // (3) Trailing horizontal spaces on fence markers stay recognized & unwire cleanly
        let ws_home = scratch.path().join("ws_home");
        fs::create_dir_all(ws_home.join(".claude")).unwrap();
        fs::write(
            ws_home.join(".claude/CLAUDE.md"),
            "# Rules\nkeep\n\n<!-- zenmap:begin -->  \nold\n<!-- zenmap:end -->\t \n",
        )
        .unwrap();
        let wf = Command::new(zmap_bin())
            .env("HOME", &ws_home)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["--audit-agents", "--fix"])
            .status()
            .unwrap();
        assert!(wf.success());
        assert_eq!(
            fs::read_to_string(ws_home.join(".claude/CLAUDE.md"))
                .unwrap()
                .matches("zenmap:begin")
                .count(),
            1
        );
        let wu = Command::new(zmap_bin())
            .env("HOME", &ws_home)
            .env("ZMAP_CACHE_DIR", &cache)
            .arg("--unwire-agents")
            .status()
            .unwrap();
        assert!(wu.success());
        assert!(
            !fs::read_to_string(ws_home.join(".claude/CLAUDE.md"))
                .unwrap()
                .contains("zenmap:begin")
        );

        // (4) `outline --depth 0` clamps cleanly to depth 1 and never outputs empty text!
        let d0_ws = scratch.path().join("d0_ws");
        fs::create_dir_all(&d0_ws).unwrap();
        fs::write(d0_ws.join("lib.rs"), "pub fn entry() {}\n").unwrap();
        let depth0 = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["outline", "--depth", "0"])
            .arg(&d0_ws)
            .output()
            .unwrap();
        assert!(depth0.status.success());
        assert!(
            !String::from_utf8_lossy(&depth0.stdout).trim().is_empty(),
            "outline --depth 0 must clamp to depth 1 instead of producing blank output"
        );
    }
}

#[test]
fn v014_non_watched_dir_edits_stay_warm_and_cli_ergonomics() {
    let scratch = TestScratchDir::new("v014_warm_and_cli");
    let cache = scratch.path().join("cache");
    let repo = scratch.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/alpha.rs"),
        "pub struct EngineConfig;\npub fn boot_engine() -> EngineConfig { EngineConfig }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/beta.rs"),
        "use crate::alpha::boot_engine;\npub fn start_system() { let _ = boot_engine(); }\n",
    )
    .unwrap();
    fs::write(repo.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();

    // Enable telemetry in isolated cache and build initial index
    let st_on = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["--telemetry", "on"])
        .status()
        .unwrap();
    assert!(st_on.success());

    let q1 = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["--repo", repo.to_str().unwrap(), "-d", "2"])
        .output()
        .unwrap();
    assert!(q1.status.success(), "implicit `zmap -d 2` failed: {:?}", q1);
    let q1_out = String::from_utf8_lossy(&q1.stdout);
    assert!(q1_out.contains("boot_engine") && q1_out.contains("start_system"));

    #[cfg(unix)]
    let stats_ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(cache.join("stats.json")).unwrap().ino()
    };

    // Touch non-watched files in BOTH repo root and `src/` (`Cargo.toml`, `README.md`, `.swap.swp`)!
    fs::write(repo.join("README.md"), "# Updated docs\n").unwrap();
    fs::write(repo.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n")
        .unwrap();
    fs::write(repo.join("src/.alpha.rs.swp"), "vim swap").unwrap();

    // Multi-path + basename outline + `--format=json` + `-k struct`: MUST hit warm cache (0 rebuilds)!
    let q2 = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["outline", "alpha.rs", "beta.rs", "-k", "fn", "--format=json"])
        .output()
        .unwrap();
    assert!(q2.status.success());
    let q2_out = String::from_utf8_lossy(&q2.stdout);
    assert!(
        q2_out.contains("boot_engine")
            && q2_out.contains("start_system")
            && !q2_out.contains("\"name\":\"EngineConfig\""),
        "multi-path + `-k fn` outline unexpected: {q2_out}"
    );

    // Space-separated `slice <file> <symbol>` and `slice <file> <start> <end>` + case-insensitive `def`/`callers`
    let sl_space = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["slice", "alpha.rs", "boot_engine"])
        .output()
        .unwrap();
    assert!(sl_space.status.success());
    assert!(String::from_utf8_lossy(&sl_space.stdout).contains("pub fn boot_engine()"));

    let sl_lines = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["slice", "Cargo.toml", "1", "2"])
        .output()
        .unwrap();
    assert!(sl_lines.status.success());
    assert!(String::from_utf8_lossy(&sl_lines.stdout).contains("[package]"));

    let ci_def = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["def", "engineconfig", "-t", "rust"])
        .output()
        .unwrap();
    assert!(ci_def.status.success());
    assert!(String::from_utf8_lossy(&ci_def.stdout).contains("EngineConfig"));

    let callers_cmd = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["callers", "boot_engine"])
        .output()
        .unwrap();
    assert!(callers_cmd.status.success());
    let callers_s = String::from_utf8_lossy(&callers_cmd.stdout);
    assert!(
        callers_s.contains("start_system") && !callers_s.contains("Definitions"),
        "`zmap callers` should set callers_only: {callers_s}"
    );

    let files_cmd = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["files", "-l", "rust"])
        .output()
        .unwrap();
    assert!(files_cmd.status.success());
    let files_s = String::from_utf8_lossy(&files_cmd.stdout);
    assert!(files_s.contains("src/alpha.rs") && files_s.contains("src/beta.rs"));

    // Verify cold_builds stayed at 1 despite non-watched edits in root and `src/`!
    let stats_json = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(
        stats_json.contains("\"cold_builds\":1,") && stats_json.contains("\"warm_hits\":6,"),
        "non-watched directory edits triggered false cold rebuild: {stats_json}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let stats_ino_after = fs::metadata(cache.join("stats.json")).unwrap().ino();
        assert_eq!(
            stats_ino_before, stats_ino_after,
            "stats.json should update in place via pwrite without churning inodes"
        );
    }

    // Verify PII redaction on CLI errors
    let _ = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["def", "--bogus-secret=UltraSecretToken123", "boot_engine"])
        .output()
        .unwrap();
    let stats_after_err = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(
        stats_after_err.contains("\"cli_err_flag\":1")
            && stats_after_err.contains("\"last_cli_err_hint\":\"--bogus-secret\"")
            && !stats_after_err.contains("UltraSecretToken123"),
        "CLI error hint failed redaction: {stats_after_err}"
    );

    // Now add an actual watched `.rs` file in `src/` -> MUST rebuild and discover new symbol!
    fs::write(repo.join("src/gamma.rs"), "pub fn brand_new_watched_fn() {}\n").unwrap();
    let q_new = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["def", "brand_new_watched_fn"])
        .output()
        .unwrap();
    assert!(q_new.status.success());
}

#[test]
fn v015_non_git_multipath_subdir_filters_and_dir_impact() {
    let dir = TestScratchDir::new("v015_scoping");
    let cache = dir.path().join("cache");
    let non_git = dir.path().join("non_git_proj");
    fs::create_dir_all(non_git.join("src/sub")).unwrap();
    fs::create_dir_all(non_git.join("tests")).unwrap();
    fs::write(non_git.join("src/sub/core.rs"), "pub fn compute_core(x: i32) -> i32 { x + 1 }\n")
        .unwrap();
    fs::write(
        non_git.join("src/caller.rs"),
        "use crate::sub::core::compute_core;\npub fn invoke_a() -> i32 { compute_core(1) }\n",
    )
    .unwrap();
    fs::write(non_git.join("tests/it.rs"), "pub fn test_it() -> i32 { compute_core(2) }\n")
        .unwrap();

    let _ = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["--telemetry", "on"])
        .output()
        .unwrap();

    // 1. Multi-path outline on non-git workspace must succeed and share single root index
    let mp = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&non_git)
        .args(["outline", "src/caller.rs", "tests/it.rs"])
        .output()
        .unwrap();
    assert!(mp.status.success(), "stderr: {}", String::from_utf8_lossy(&mp.stderr));
    let mp_out = String::from_utf8_lossy(&mp.stdout);
    assert!(mp_out.contains("invoke_a") && mp_out.contains("test_it"), "out:\n{mp_out}");

    // 2. Subsequent subpath `outline`, `files`, `def`, `callers`, `slice`, and `impact` stay warm (`cold_builds == 1`)!
    let sub_o = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&non_git)
        .args(["outline", "src/sub/core.rs"])
        .output()
        .unwrap();
    assert!(sub_o.status.success());

    let sub_ls = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&non_git)
        .args(["files", "src"])
        .output()
        .unwrap();
    assert!(sub_ls.status.success());
    let ls_out = String::from_utf8_lossy(&sub_ls.stdout);
    assert!(ls_out.contains("src/sub/core.rs") && !ls_out.contains("tests/it.rs"), "ls:\n{ls_out}");

    // 3. `-f <subdir>` and trailing `<subdir>` on `def` must filter strictly
    let def_miss = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&non_git)
        .args(["def", "-f", "tests", "compute_core"])
        .output()
        .unwrap();
    assert_eq!(def_miss.status.code(), Some(1), "compute_core is not defined in tests/");

    let def_trail_miss = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&non_git)
        .args(["def", "compute_core", "tests"])
        .output()
        .unwrap();
    assert_eq!(def_trail_miss.status.code(), Some(1));

    let def_hit = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&non_git)
        .args(["def", "compute_core", "src/sub"])
        .output()
        .unwrap();
    assert!(def_hit.status.success());

    // 4. `callers -f <file>` and trailing `<file>` filter reference sites
    let cal_scoped = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&non_git)
        .args(["callers", "-f", "src/caller.rs", "compute_core"])
        .output()
        .unwrap();
    assert!(cal_scoped.status.success());
    let cal_out = String::from_utf8_lossy(&cal_scoped.stdout);
    assert!(
        cal_out.contains("src/caller.rs") && !cal_out.contains("tests/it.rs"),
        "cal:\n{cal_out}"
    );

    // 5. Directory-scoped `slice src/sub:compute_core` and directory blast-radius `impact src/sub`
    let sl_dir = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&non_git)
        .args(["slice", "src/sub:compute_core"])
        .output()
        .unwrap();
    assert!(sl_dir.status.success());
    assert!(String::from_utf8_lossy(&sl_dir.stdout).contains("pub fn compute_core"));

    let imp_dir = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&non_git)
        .args(["impact", "src/sub"])
        .output()
        .unwrap();
    assert!(imp_dir.status.success());
    let imp_out = String::from_utf8_lossy(&imp_dir.stdout);
    assert!(imp_out.contains("invoke_a"), "dir impact missed caller: {imp_out}");

    let stats_json = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(
        stats_json.contains("\"cold_builds\":1,"),
        "expected exactly 1 cold build across all subpath queries on non-git workspace: {stats_json}"
    );
}

#[test]
fn v016_telemetry_driven_budgets_enums_refs_slices_and_ast_grep_scan() {
    let dir = TestScratchDir::new("v016_telemetry");
    let ws = dir.path().join("proj");
    let cache = dir.path().join("cache");
    fs::create_dir_all(ws.join("src")).unwrap();

    fs::write(
        ws.join("src/types.rs"),
        "pub const MAX_CACHE_LIMIT: usize = 4096;\n\
         pub enum TelemetryKind {\n\
             Outline,\n\
             Slice { found: bool },\n\
         }\n\
         pub enum OtherEnum {\n\
             Outline,\n\
         }\n\
         pub struct StatsLedger {\n\
             pub total_queries: u64,\n\
             // fake_comment_field should never match\n\
             pub warm_hits: u64,\n\
         }\n\
         impl StatsLedger {\n\
             pub fn open_ledger() -> Self {\n\
                 Self { total_queries: 0, warm_hits: 0 }\n\
             }\n\
             pub fn lookup_entry(&self, text: &str) -> usize {\n\
                 text.len() + MAX_CACHE_LIMIT\n\
             }\n\
         }\n\
         macro_rules! emit_json {\n\
             ($x:expr) => { $x };\n\
         }\n",
    )
    .unwrap();

    fs::write(
        ws.join("src/caller.rs"),
        "use crate::types::{MAX_CACHE_LIMIT, OtherEnum, StatsLedger, TelemetryKind};\n\
         pub fn run_pipeline(buf: &[u8]) -> usize {\n\
             let _k = TelemetryKind::Slice { found: true };\n\
             let _o = OtherEnum::Outline;\n\
             let _slice_noise = buf.iter().count();\n\
             let s = StatsLedger::open_ledger();\n\
             emit_json!(s.lookup_entry(\"hi\")) + MAX_CACHE_LIMIT\n\
         }\n\
         pub fn helper_slice(v: &[u8]) -> &[u8] {\n\
             &v[..]\n\
         }\n\
         pub fn call_lower_slice(x: &Helper) {\n\
             x.slice();\n\
         }\n\
         pub struct Helper;\n\
         impl Helper { pub fn slice(&self) {} }\n",
    )
    .unwrap();

    fs::write(
        ws.join("src/poly.py"),
        "from enum import Enum\nclass Color(Enum):\n    Red = 1\n    Blue = 2\ndef paint() -> Color:\n    return Color.Red\n",
    )
    .unwrap();

    fs::write(
        ws.join("src/mode.ts"),
        "export enum RunMode { Fast = 'fast', Safe = 'safe' }\n\
         export function pickMode(): RunMode { return RunMode.Fast; }\n",
    )
    .unwrap();

    Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["--telemetry", "on"])
        .output()
        .unwrap();

    // 1. Pre-subcommand flags (`zmap --budget 1500 outline src`) + default outline hides enum variants
    let pre_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["--budget", "1500", "outline", "src"])
        .output()
        .unwrap();
    assert!(pre_out.status.success(), "stderr: {}", String::from_utf8_lossy(&pre_out.stderr));
    let out_txt = String::from_utf8_lossy(&pre_out.stdout);
    assert!(
        out_txt.contains("TelemetryKind") && !out_txt.contains("Outline,"),
        "default outline should stay compact without enum variant spam:\n{out_txt}"
    );

    // 2. Enum variants across Rust, Python, TypeScript + non-call refs without lowercase `.slice()` false positives!
    for q in [
        "TelemetryKind::Slice",
        "Color.Red",
        "RunMode.Fast",
        "crate::caller::run_pipeline",
        "crate::run_pipeline",
        "self.lookup_entry",
        "Self::open_ledger",
        "StatsLedger::lookup_entry()",
        "emit_json!",
        "StatsLedger::total_queries",
        "StatsLedger.warm_hits",
    ] {
        let r = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&ws)
            .args(["def", q])
            .output()
            .unwrap();
        assert!(
            r.status.success(),
            "def {q} failed (rc={:?}): {}{}",
            r.status.code(),
            String::from_utf8_lossy(&r.stdout),
            String::from_utf8_lossy(&r.stderr)
        );
    }
    // Comment words or nonexistent fields on real structs MUST still fail with exit 1!
    for bad in ["StatsLedger::fake_comment_field", "StatsLedger.nonexistent_xyz"] {
        let r = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&ws)
            .args(["def", bad])
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(1), "def {bad} must fail!");
    }

    // Qualified enum variant callers: finds `TelemetryKind::Slice`, NEVER `x.slice()`!
    let cal_var = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["callers", "TelemetryKind::Slice"])
        .output()
        .unwrap();
    assert!(cal_var.status.success());
    let cal_var_txt = String::from_utf8_lossy(&cal_var.stdout);
    assert!(
        cal_var_txt.contains("run_pipeline") && !cal_var_txt.contains("call_lower_slice"),
        "qualified enum variant leaked lowercase .slice() call:\n{cal_var_txt}"
    );

    // Sibling enum disambiguation: `TelemetryKind::Outline` has 0 callers even though `OtherEnum::Outline` is used!
    let cal_other = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["callers", "TelemetryKind::Outline"])
        .output()
        .unwrap();
    assert_eq!(
        cal_other.status.code(),
        Some(1),
        "TelemetryKind::Outline must not match OtherEnum::Outline: {}",
        String::from_utf8_lossy(&cal_other.stdout)
    );

    // Constant & Python/TS enum member callers!
    for q in ["MAX_CACHE_LIMIT", "Color.Red", "RunMode.Fast"] {
        let cr = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&ws)
            .args(["callers", q])
            .output()
            .unwrap();
        assert!(cr.status.success(), "callers {q} failed!");
    }

    // 3. Cross-file imported symbol slice (`src/caller.rs:open_ledger`), field slice (`StatsLedger::total_queries`),
    // and `<citing_code>` `1:4:src/types.rs`!
    for sp in ["src/caller.rs:open_ledger", "StatsLedger::total_queries", "1:4:src/types.rs"] {
        let sr = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&ws)
            .args(["slice", sp])
            .output()
            .unwrap();
        assert!(sr.status.success(), "slice {sp} failed!");
    }
    let bad_sl = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["slice", "src/poly.py:open_ledger"])
        .output()
        .unwrap();
    assert_eq!(
        bad_sl.status.code(),
        Some(1),
        "unreferenced symbol in another file must still return exit 1"
    );

    // 4. Universal `--budget` across `def`, `refs`, `impact`, `slice`, and `files` (valid JSON!)
    for args in [
        &["def", "--budget", "40", "--json", "Outline"][..],
        &["refs", "--budget", "30", "--json", "MAX_CACHE_LIMIT"][..],
        &["impact", "--budget", "30", "--json", "MAX_CACHE_LIMIT"][..],
        &["slice", "--budget", "15", "--json", "run_pipeline"][..],
        &["files", "--budget", "15", "--json"][..],
    ] {
        let br = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&ws)
            .args(args)
            .output()
            .unwrap();
        assert!(br.status.success(), "budget {:?} failed: {:?}", args, br);
        let j = String::from_utf8_lossy(&br.stdout);
        assert!(j.starts_with('{') && j.ends_with("}\n"), "invalid JSON for {:?}: {j}", args);
    }

    // 5. `ast-grep` wrapper: warm `.zmi` Tier-1 lookup + `ast-grep scan --inline-rules` zero-match exit 0!
    let shim_dir = dir.path().join("shims");
    fs::create_dir_all(&shim_dir).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(zmap_bin(), shim_dir.join("ast-grep")).unwrap();
    #[cfg(unix)]
    {
        let ag_decl = Command::new(shim_dir.join("ast-grep"))
            .env("ZMAP_CACHE_DIR", &cache)
            .env("ZMAP_NO_GREP_FOR_TEST", "1")
            .current_dir(&ws)
            .args(["run", "-p", "fn nonexistent_decl_xyz($$$)", "-l", "rust", "--json=compact"])
            .output()
            .unwrap();
        assert_eq!(ag_decl.status.code(), Some(1));
        assert_eq!(String::from_utf8_lossy(&ag_decl.stdout), "[]\n");

        let ag_scan_empty = Command::new(shim_dir.join("ast-grep"))
            .env("ZMAP_CACHE_DIR", &cache)
            .env("ZMAP_NO_GREP_FOR_TEST", "1")
            .current_dir(&ws)
            .args([
                "scan",
                "--inline-rules",
                "id: t\nlanguage: rust\nrule:\n  pattern: nonexistent_scan_token_xyz($$$)\n",
                "--json=compact",
            ])
            .output()
            .unwrap();
        assert_eq!(ag_scan_empty.status.code(), Some(0), "ast-grep scan must exit 0 on 0 matches!");
        assert_eq!(String::from_utf8_lossy(&ag_scan_empty.stdout), "[]\n");
    }

    let st = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(st.contains("\"cli_errors\":0,"), "unexpected cli_errors in ledger: {st}");
}

#[test]
fn v017_worktree_cache_typeref_and_slice_ergonomics() {
    let dir = TestScratchDir::new("v017_telemetry");
    let ws = dir.path().join("ws");
    let cache = dir.path().join("cache");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join(".gitignore"), "ignored_eval.py\n").unwrap();

    fs::write(
        ws.join("src/schemas.py"),
        "class InvoicePayload:\n    amount_cents: int\n\nclass InvoiceReceipt:\n    ok: bool\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/api.py"),
        "from .schemas import InvoicePayload, InvoiceReceipt\n\nclass OrderBundle:\n    invoice: InvoicePayload\n\nasync def settle_invoice(payload: InvoicePayload) -> InvoiceReceipt:\n    return None\n\ndef unused_leaf_fn() -> int:\n    return 7\n\ndef helper_for_tests() -> int:\n    return 9\n\ndef test_calls_helper() -> None:\n    helper_for_tests()\n",
    )
    .unwrap();
    fs::write(ws.join("src/reexport_only.py"), "from .schemas import InvoicePayload\nx = 1\n")
        .unwrap();
    fs::write(
        ws.join("ignored_eval.py"),
        "def eval_entry(seed: int) -> int:\n    return seed + 1\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/ui.tsx"),
        "export interface BadgeSpec {\n  label: string;\n}\nexport interface CardProps {\n  badge: BadgeSpec;\n}\nexport type AnyBanner = BadgeSpec | Error;\nexport const renderHero = (spec: BadgeSpec): void => {};\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/engine.rs"),
        "pub struct RuntimeConfig {\n    pub workers: usize,\n}\npub struct EngineFault {\n    pub code: u32,\n}\npub struct EngineState {\n    pub cfg: RuntimeConfig,\n}\npub enum EventMsg {\n    Failed { fault: EngineFault },\n}\nimpl EngineState {\n    pub fn new(cfg: RuntimeConfig) -> Result<Self, EngineFault> {\n        Ok(Self { cfg })\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/svc.go"),
        "package svc\ntype ConnPool struct { Max int }\ntype Service struct { Pool *ConnPool }\nfunc OpenService(Req *ConnPool) *Service { return nil }\n",
    )
    .unwrap();

    let _ = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["--telemetry", "on"])
        .output()
        .unwrap();

    // 1. Polyglot signature, field, & annotation TypeRefs (FastAPI/Pydantic, TS interface/type/arrow, Rust struct/enum-payload, Go)
    for (sym, expected_callers) in [
        ("InvoicePayload", &["OrderBundle", "settle_invoice"][..]),
        ("BadgeSpec", &["CardProps", "AnyBanner", "renderHero"][..]),
        ("RuntimeConfig", &["EngineState", "new"][..]),
        ("EngineFault", &["EventMsg", "new"][..]),
        ("ConnPool", &["Service", "OpenService"][..]),
    ] {
        let out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&ws)
            .args(["refs", sym, "--callers"])
            .output()
            .unwrap();
        assert!(out.status.success(), "refs {sym} failed: {:?}", out);
        let s = String::from_utf8_lossy(&out.stdout);
        for exp in expected_callers {
            assert!(s.contains(exp), "refs {sym} missing caller {exp}; got:\n{s}");
        }
    }

    // 2. Authoritative leaf proof for `refs --callers` & `--no-tests` vs true unknown miss
    let leaf = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["refs", "unused_leaf_fn", "--callers"])
        .output()
        .unwrap();
    assert_eq!(leaf.status.code(), Some(1), "0 callers keeps standard Unix exit 1");
    assert!(String::from_utf8_lossy(&leaf.stdout).contains("No callers found for unused_leaf_fn"));

    let hidden = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["refs", "helper_for_tests", "--callers", "--no-tests"])
        .output()
        .unwrap();
    assert_eq!(hidden.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&hidden.stdout).contains("hidden by --no-tests"));

    let st_after_leaf = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(
        st_after_leaf.contains("\"miss_refs\":0,"),
        "defined leaf symbol must not pollute miss_refs: {st_after_leaf}"
    );

    let unknown = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["refs", "totally_unknown_symbol_xyz", "--callers"])
        .output()
        .unwrap();
    assert_eq!(unknown.status.code(), Some(1));
    assert!(unknown.stdout.is_empty());

    // 3. `slice` LSP `line:0`, `line:col-line:col`, `file(line,col)`, space-separated `Type::method`,
    // direct-import cross-file `slice`, gitignored AST `slice`, and directory `slice`!
    for args in [
        &["slice", "src/api.py:6:0"][..],
        &["slice", "src/api.py:3:1-7:10"][..],
        &["slice", "src/api.py(6,4)"][..],
        &["slice", "src/engine.rs", "EngineState::new"][..],
        &["slice", "src/reexport_only.py:InvoicePayload"][..],
        &["slice", "ignored_eval.py:eval_entry"][..],
        &["slice", "src"][..],
    ] {
        let sl = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&ws)
            .args(args)
            .output()
            .unwrap();
        assert!(
            sl.status.success() && !sl.stdout.is_empty(),
            "slice {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&sl.stdout),
            String::from_utf8_lossy(&sl.stderr)
        );
    }

    // 4. Obsolete-version `.zmi` & `.zmp` sweep during `prune_cache_dir(PruneExpired)`!
    let obs_zmi = cache.join("ws_deadbeef0000000000000001.zmi");
    let obs_zmp = cache.join("wtpool_deadbeef0000000000000001.zmp");
    let mut fake_zmi = vec![0u8; 4096 + 224];
    fake_zmi[0..8].copy_from_slice(b"ZMAPIDX1");
    fake_zmi[4096..4104].copy_from_slice(b"ZMAPIDX1");
    fake_zmi[4104..4108].copy_from_slice(&4u32.to_le_bytes()); // old INDEX_VERSION = 4
    fs::write(&obs_zmi, &fake_zmi).unwrap();
    let mut fake_zmp = vec![0u8; 64];
    fake_zmp[0..8].copy_from_slice(b"ZMAPWTP9"); // old POOL_MAGIC
    fs::write(&obs_zmp, &fake_zmp).unwrap();
    // Backdate mtimes by 30 seconds so `stem_age > 5` triggers obsolete-schema sweep.
    let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(30);
    fs::File::options()
        .write(true)
        .open(&obs_zmi)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(old_time))
        .unwrap();
    fs::File::options()
        .write(true)
        .open(&obs_zmp)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(old_time))
        .unwrap();

    let sum = zenmap::index::prune_cache_dir(&cache, zenmap::index::CachePruneMode::PruneExpired)
        .unwrap();
    assert!(sum.removed_files >= 2, "expected obsolete .zmi + .zmp to be swept: {sum:?}");
    assert!(!obs_zmi.exists() && !obs_zmp.exists());

    // 5. Verify zero-PII `last_miss_hint` telemetry
    let _ = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["slice", "src/missing_secret_file.py:10"])
        .output()
        .unwrap();
    let st = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(st.contains("\"last_miss_hint\":\"slice-missing-file\""), "ledger: {st}");
    assert!(!st.contains("missing_secret_file"), "PII leaked into stats.json: {st}");
}

#[test]
fn v018_outline_globs_symbols_gitignored_and_multi_workspace() {
    let scratch = TestScratchDir::new("v018_outline");
    let cache = scratch.path().join("cache");
    let repo_a = scratch.path().join("alpha_repo");
    let repo_b = scratch.path().join("beta_repo");
    let umbrella = scratch.path().join("umbrella");
    fs::create_dir_all(repo_a.join(".git")).unwrap();
    fs::create_dir_all(repo_a.join("src/sub")).unwrap();
    fs::create_dir_all(repo_b.join(".git")).unwrap();
    fs::create_dir_all(repo_b.join("src")).unwrap();
    fs::create_dir_all(&umbrella).unwrap();

    fs::write(repo_a.join(".gitignore"), "scratch_note.py\n").unwrap();
    fs::write(repo_a.join("Cargo.toml"), "[package]\nname = \"alpha\"\n").unwrap();
    fs::write(
        repo_a.join("scratch_note.py"),
        "def adhoc_helper(seed: int) -> int:\n    return seed + 7\n",
    )
    .unwrap();
    fs::write(
        repo_a.join("src/mod_a.rs"),
        "pub enum TaskStatus {\n    Pending,\n    Complete,\n}\n\npub struct OrderBook {\n    pub depth: usize,\n}\n\nimpl OrderBook {\n    pub fn best_bid(&self) -> usize {\n        self.depth\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        repo_a.join("src/sub/leaf.py"),
        "def compute_leaf(x: int) -> int:\n    return x * 2\n",
    )
    .unwrap();
    fs::write(repo_b.join("src/service.go"), "package src\n\nfunc ServeBeta() int { return 42 }\n")
        .unwrap();

    let _ = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["--telemetry", "on"])
        .output()
        .unwrap();

    // 1. Gitignored workspace source file outlined on the fly (both text and JSON)
    let ig_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["outline", "scratch_note.py"])
        .output()
        .unwrap();
    assert!(ig_out.status.success());
    let ig_txt = String::from_utf8_lossy(&ig_out.stdout);
    assert!(ig_txt.contains("adhoc_helper"), "gitignored outline missed symbol: {ig_txt}");

    let ig_json = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["outline", "scratch_note.py", "--json"])
        .output()
        .unwrap();
    assert!(ig_json.status.success());
    assert!(String::from_utf8_lossy(&ig_json.stdout).contains("\"name\":\"adhoc_helper\""));

    // 2. Existing non-code workspace file (`Cargo.toml`) exits 0 with empty outline (never EXIT 2)
    let toml_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["outline", "Cargo.toml"])
        .output()
        .unwrap();
    assert!(toml_out.status.success(), "Cargo.toml failed: {:?}", toml_out);
    assert!(toml_out.stdout.is_empty());

    // 3. Glob patterns (`src/**/*.py`, `*.rs`, `{src/mod_a.rs,src/sub/leaf.py}`) in `outline` and `files`
    let glob_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["outline", "src/**/*.py"])
        .output()
        .unwrap();
    assert!(glob_out.status.success());
    let glob_txt = String::from_utf8_lossy(&glob_out.stdout);
    assert!(glob_txt.contains("compute_leaf") && !glob_txt.contains("OrderBook"), "{glob_txt}");

    let brace_files = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["files", "src/{mod_a.rs,sub/*.py}"])
        .output()
        .unwrap();
    assert!(brace_files.status.success());
    let bf_txt = String::from_utf8_lossy(&brace_files.stdout);
    assert!(bf_txt.contains("src/mod_a.rs") && bf_txt.contains("src/sub/leaf.py"), "{bf_txt}");

    // 4. Bare symbol/enum outline (`outline OrderBook`, `outline TaskStatus`) & `file:Symbol` / `file:lines`
    let sym_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["outline", "OrderBook"])
        .output()
        .unwrap();
    assert!(sym_out.status.success());
    let sym_txt = String::from_utf8_lossy(&sym_out.stdout);
    assert!(
        sym_txt.contains("OrderBook")
            && sym_txt.contains("best_bid")
            && !sym_txt.contains("compute_leaf"),
        "symbol outline unexpected: {sym_txt}"
    );

    let enum_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["outline", "TaskStatus"])
        .output()
        .unwrap();
    assert!(enum_out.status.success());
    let enum_txt = String::from_utf8_lossy(&enum_out.stdout);
    assert!(enum_txt.contains("Pending") && enum_txt.contains("Complete"), "{enum_txt}");

    let file_sym_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["outline", "src/mod_a.rs:OrderBook"])
        .output()
        .unwrap();
    assert!(file_sym_out.status.success());
    assert!(String::from_utf8_lossy(&file_sym_out.stdout).contains("best_bid"));

    // 5. Redundant `<repo_basename>/...` prefix (`alpha_repo/src/mod_a.rs`) & implicit `zmap file:lines`
    let red_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["outline", "alpha_repo/src"])
        .output()
        .unwrap();
    assert!(red_out.status.success());
    assert!(String::from_utf8_lossy(&red_out.stdout).contains("OrderBook"));

    let imp_slice = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["alpha_repo/src/mod_a.rs:6-8"])
        .output()
        .unwrap();
    assert!(imp_slice.status.success());
    assert!(String::from_utf8_lossy(&imp_slice.stdout).contains("pub struct OrderBook"));

    // 6. Multi-workspace `zmap outline ../alpha_repo/src ../beta_repo/src` from umbrella dir!
    let multi_ws = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&umbrella)
        .args([
            "outline",
            repo_a.join("src").to_str().unwrap(),
            repo_b.join("src").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        multi_ws.status.success(),
        "multi-ws stderr: {}",
        String::from_utf8_lossy(&multi_ws.stderr)
    );
    let mw_txt = String::from_utf8_lossy(&multi_ws.stdout);
    assert!(
        mw_txt.contains("alpha_repo/src/mod_a.rs:") && mw_txt.contains("beta_repo/src/service.go:"),
        "multi-ws output: {mw_txt}"
    );

    let multi_json = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&umbrella)
        .args([
            "outline",
            repo_a.join("src").to_str().unwrap(),
            repo_b.join("src").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(multi_json.status.success());
    let mj_txt = String::from_utf8_lossy(&multi_json.stdout);
    assert!(
        mj_txt.contains("alpha_repo/src/mod_a.rs") && mj_txt.contains("beta_repo/src/service.go")
    );

    // 7. Verify all 6 legitimate scope patterns above produced ZERO cli_errors, while a
    // genuinely nonexistent scope still exits 2 and records `empty-scope` without PII!
    let st_before = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(st_before.contains("\"cli_errors\":0,"), "unexpected cli_errors: {st_before}");

    let miss_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo_a)
        .args(["outline", "nonexistent_secret_dir/nope.rs"])
        .output()
        .unwrap();
    assert_eq!(miss_out.status.code(), Some(2));
    let st = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(st.contains("\"last_cli_err_hint\":\"empty-scope\""), "{st}");
    assert!(!st.contains("nonexistent_secret_dir"), "{st}");
}

#[test]
fn v019_symlink_containment_and_java_cpp_solidity_field_return_typerefs() {
    let scratch = TestScratchDir::new("v019_containment_typerefs");
    let cache = scratch.path().join("cache");
    let repo = scratch.path().join("repo");
    let outside = scratch.path().join("outside_secret");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.py"), "def ultra_private_fn() -> int:\n    return 99\n")
        .unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.join("secret.py"), repo.join("escape_link.py")).unwrap();
        let esc = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&repo)
            .args(["outline", "escape_link.py"])
            .output()
            .unwrap();
        assert_eq!(esc.status.code(), Some(2));
        let esc_all = format!(
            "{}{}",
            String::from_utf8_lossy(&esc.stdout),
            String::from_utf8_lossy(&esc.stderr)
        );
        assert!(
            !esc_all.contains("ultra_private_fn") && !esc_all.contains("outside_secret"),
            "in-repo symlink escaped workspace boundary: {esc_all}"
        );
    }

    fs::write(
        repo.join("src/Billing.java"),
        "package demo;\npublic record ChargeRow(TaxBucket bucket) {}\npublic class BillingFacade {\n    private PaymentGateway gateway;\n    public ChargeReceipt capture(InvoiceSpec spec) { return null; }\n}\nclass TaxBucket {}\nclass PaymentGateway {}\nclass InvoiceSpec {}\nclass ChargeReceipt {}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/Vault.sol"),
        "pragma solidity ^0.8.20;\ntype ShareAmount is VaultUnit;\nstruct VaultUnit { uint256 raw; }\nstruct StakeOrder { RewardToken asset; }\ncontract StakingVault {\n    RewardToken public rewardAsset;\n    function deposit(StakeOrder calldata order) external returns (bool) { return true; }\n}\ncontract RewardToken {}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/engine.hpp"),
        "struct ConnPool {};\nstruct QueryPlan {};\nusing PlanAlias = QueryPlan;\ntypedef ConnPool PoolHandle;\nclass ExecutionNode {\n    ConnPool* pool;\npublic:\n    QueryPlan build_plan();\n};\n",
    )
    .unwrap();

    for (sym, expected_substr) in [
        ("TaxBucket", "ChargeRow"),
        ("PaymentGateway", "BillingFacade"),
        ("ChargeReceipt", "BillingFacade::capture"),
        ("InvoiceSpec", "BillingFacade::capture"),
        ("VaultUnit", "ShareAmount"),
        ("RewardToken", "StakeOrder"),
        ("ConnPool", "ExecutionNode"),
        ("QueryPlan", "ExecutionNode::build_plan"),
    ] {
        let out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&repo)
            .args(["refs", sym, "--callers"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "refs {sym} --callers failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains(expected_substr), "expected {expected_substr} for {sym}, got: {txt}");
    }
}

#[test]
fn v0110_warm_flag_and_slice_in_file_fallbacks() {
    let scratch = TestScratchDir::new("v0110_telemetry");
    let cache = scratch.path().join("cache");
    let repo = scratch.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    fs::write(
        repo.join("README.md"),
        "# Demo\n\n## Quick Setup\nRun `zmap outline` first.\n\n## Architecture\nZero daemon.\n",
    )
    .unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nmemmap2 = \"0.9\"\n\n[dev-dependencies]\ntempfile = \"3\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/pipeline.py"),
        "phase_prompts = {\n    \"intro\": \"hello\",\n    \"outro\": \"world\",\n}\n\ndef _build_prompt(topic: str) -> str:\n    def inner_validator(raw: str) -> bool:\n        return len(raw) > 0\n    assert inner_validator(topic)\n    return phase_prompts[\"intro\"] + topic\n\ndef run_stage(seed: str) -> str:\n    custom_metric_tag = \"stage_alpha\"\n    return _build_prompt(seed + custom_metric_tag)\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/_scientific.py"),
        "class KgWriterAgent:\n    pass\n\ndef _eval_scientific_claim(claim: str) -> bool:\n    return len(claim) > 0\n\nSTAGE_HANDLERS = {\"eval\": _eval_scientific_claim}\n\ndef test_only_helper() -> int:\n    return 42\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/ledger.rs"),
        "// miss_slice_sym comment noise must never appear in refs\npub enum MissShape {\n    MissingFile,\n    MissingSymInFile,\n}\n\npub struct StatsRow {\n    pub miss_slice_sym: u64,\n    pub warm_hits: u64,\n}\n\npub fn reset_row() -> StatsRow {\n    let _lit = \"miss_slice_sym\";\n    StatsRow { miss_slice_sym: 0, warm_hits: 0 }\n}\n",
    )
    .unwrap();

    // Enable local redacted telemetry in this isolated test cache
    let tel = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["--telemetry", "on"])
        .output()
        .unwrap();
    assert!(tel.status.success());

    // 1. `--warm`, `--index`, `--outline`, and `outline --warm` succeed with zero CLI errors!
    for args in [
        &["--warm"][..],
        &["--index"][..],
        &["--outline", "src"][..],
        &["outline", "--warm", "src"][..],
        &["--status"][..],
    ] {
        let out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "args {args:?} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. All real-world `slice <file>:<selector>` shapes that previously triggered `slice-missing-sym`!
    for (spec, expected) in [
        // Lowercase module-level multi-line dict assignment
        ("src/pipeline.py:phase_prompts", "\"outro\": \"world\""),
        // Underscore-stripped / camelCase normalized match against `def _build_prompt`
        ("src/pipeline.py:build_prompt", "def _build_prompt"),
        ("src/pipeline.py:buildPrompt", "def _build_prompt"),
        // Nested helper function inside an outer Python function
        ("src/pipeline.py:inner_validator", "def inner_validator"),
        // In-file local variable / identifier occurrence inside a single specified file
        ("src/pipeline.py:custom_metric_tag", "stage_alpha"),
        // `rg -n` copy-paste `<file>:<line>:<sym_or_snippet>` and `<file>:<sym>:<range>`
        ("src/pipeline.py:6:def _build_prompt", "def _build_prompt"),
        ("src/pipeline.py:run_stage:12-14", "custom_metric_tag"),
        // Comma-separated multi-symbol selector in one file
        ("src/ledger.rs:StatsRow,reset_row", "pub fn reset_row"),
        // Bare struct field without `StatsRow.` prefix when file is given
        ("src/ledger.rs:miss_slice_sym", "pub miss_slice_sym: u64"),
        // Partial word-subsequence / substring match in named file (`run_stage` via `stage`)
        ("src/pipeline.py:stage", "def run_stage"),
        // Non-indexed config section header (`Cargo.toml:dependencies`) & Markdown heading (`README.md:Quick Setup`)
        ("Cargo.toml:dependencies", "memmap2 = \"0.9\""),
        ("README.md:Quick Setup", "Run `zmap outline` first."),
        // `git diff` `b/...` path prefix, wrong-directory guess, and leading-`_` Python filename (`scientific.py` -> `_scientific.py`)
        ("b/src/ledger.rs:StatsRow", "pub struct StatsRow"),
        ("wrong_dir/ledger.rs:StatsRow", "pub struct StatsRow"),
        ("src/scientific.py:_eval_scientific_claim", "def _eval_scientific_claim"),
        ("scientific.py:eval_claim", "def _eval_scientific_claim"),
    ] {
        let out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&repo)
            .args(["slice", spec])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "slice {spec} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains(expected), "slice {spec} missing {expected:?}, got:\n{txt}");
    }

    // 2b. `def` resolves `_`/camelCase mismatches (`build_prompt` -> `_build_prompt`),
    //     bare enum variants (`MissingSymInFile`), bare struct fields (`miss_slice_sym`),
    //     and top-level module variables (`phase_prompts`), while ignoring indented locals!
    for (sym, expected) in [
        ("build_prompt", "_build_prompt"),
        ("buildPrompt", "_build_prompt"),
        ("MissingSymInFile", "MissShape.MissingSymInFile"),
        ("miss_slice_sym", "StatsRow.pub miss_slice_sym: u64"),
        ("phase_prompts", "phase_prompts = {"),
        ("KgWriter", "class KgWriterAgent"),
        ("eval_claim", "def _eval_scientific_claim"),
    ] {
        let out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&repo)
            .args(["def", sym])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "def {sym} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains(expected), "def {sym} missing {expected:?}, got:\n{txt}");
    }
    let local_miss = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["def", "custom_metric_tag"])
        .output()
        .unwrap();
    assert_eq!(local_miss.status.code(), Some(1), "indented local var must not match bare def!");

    // 2c. Cross-directory relative `slice` (`repo/src/ledger.rs:StatsRow` & `../repo/src/scientific.py:eval_claim`)
    let sibling = scratch.path().join("sibling_cwd");
    fs::create_dir_all(&sibling).unwrap();
    for (cwd_dir, rel_spec, expected) in [
        (scratch.path(), "repo/src/ledger.rs:StatsRow", "pub struct StatsRow"),
        (&sibling, "../repo/src/scientific.py:eval_claim", "def _eval_scientific_claim"),
    ] {
        let out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(cwd_dir)
            .args(["slice", rel_spec])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cross-dir slice {rel_spec} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains(expected));
    }

    // 2d. `refs` resolves bare & qualified struct fields (`miss_slice_sym`, `StatsRow::warm_hits`),
    //     module-level dicts (`phase_prompts`), functions passed by value (`_eval_scientific_claim`),
    //     normalized `_`/camelCase callers (`buildPrompt`), and `,`/`|` multi-symbol alternations —
    //     without matching comment/string noise (`:1` or `:13`) and with `0` `miss_refs`!
    for (args, expected, forbidden) in [
        (
            &["refs", "miss_slice_sym"][..],
            &["StatsRow.pub miss_slice_sym: u64", "in reset_row"][..],
            &["src/ledger.rs:1\t", "src/ledger.rs:13\t"][..],
        ),
        (&["refs", "StatsRow::warm_hits"][..], &["in reset_row"][..], &[][..]),
        (
            &["refs", "phase_prompts"][..],
            &["[var]\tphase_prompts = {", "in _build_prompt"][..],
            &[][..],
        ),
        (
            &["refs", "_eval_scientific_claim", "--callers"][..],
            &["src/_scientific.py:7\tin STAGE_HANDLERS"][..],
            &[][..],
        ),
        (&["refs", "buildPrompt", "--callers"][..], &["in run_stage"][..], &[][..]),
        (
            &["refs", "miss_slice_sym|warm_hits"][..],
            &["=== miss_slice_sym ===", "=== warm_hits ==="][..],
            &[][..],
        ),
        (
            &["def", "StatsRow|reset_row"][..],
            &["pub struct StatsRow", "pub fn reset_row"][..],
            &[][..],
        ),
    ] {
        let out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "args {args:?} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        for exp in expected {
            assert!(txt.contains(exp), "args {args:?} missing {exp:?}, got:\n{txt}");
        }
        for bad in forbidden {
            assert!(!txt.contains(bad), "args {args:?} leaked noise {bad:?}, got:\n{txt}");
        }
    }
    let test_only_refs = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["refs", "test_only_helper", "--no-tests"])
        .output()
        .unwrap();
    assert_eq!(test_only_refs.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&test_only_refs.stdout).contains("test-only symbol defined at"),
        "expected test-only diagnostic, got: {}",
        String::from_utf8_lossy(&test_only_refs.stdout)
    );

    // 3. Genuinely nonexistent symbol in an indexed file MUST still exit 1, print available symbols, and record `miss_slice_sym`
    let miss = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args(["slice", "src/ledger.rs:totally_nonexistent_ident_xyz"])
        .output()
        .unwrap();
    assert_eq!(miss.status.code(), Some(1));
    let miss_out = String::from_utf8_lossy(&miss.stdout);
    assert!(
        miss_out.contains("symbols in file:") && miss_out.contains("StatsRow"),
        "expected symbol hint on miss, got: {miss_out}"
    );

    let st = fs::read_to_string(cache.join("stats.json")).unwrap();
    assert!(st.contains("\"cli_errors\":0"), "expected 0 cli_errors, got: {st}");
    assert!(st.contains("\"miss_refs\":0,"), "expected 0 miss_refs, got: {st}");
    assert!(st.contains("\"miss_slice_sym\":1"), "expected exactly 1 miss_slice_sym, got: {st}");
}
