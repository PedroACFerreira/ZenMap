//! Suite 3: Out-of-repo `0700`/`0600` cache privacy, 4-KiB NH-SipHash MAC bit-flip fault injection
//! and fail-closed recovery, concurrent file-truncation SIGBUS immunity, symlink-loop immunity,
//! umbrella-root exit-code `2` guard, and TTY ANSI escape sanitization.

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::{
    fs,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use zenmap::{
    auth::load_or_create_auth_key,
    index::{format::MappedIndex, open_or_build_index_in},
    sys::{TestScratchDir, sanitize_tty_str},
};

fn zmap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zmap")
}

#[test]
fn private_permissions_zero_repo_footprint_and_mac_bitflip_fail_closed_recovery() {
    let scratch = TestScratchDir::new("faults");
    let repo = scratch.path().join("repo");
    let cache = scratch.path().join("priv_cache");
    fs::create_dir_all(repo.join("src")).unwrap();

    // Populate enough symbols to span multiple 4-KiB pages in `.zmi`
    let mut big_rs = String::with_capacity(32_000);
    for idx in 0..220 {
        big_rs.push_str(&format!(
            "/// Doc for target_{idx}\npub fn target_sym_{idx}(x: usize) -> usize {{ x + {idx} }}\n"
        ));
    }
    fs::write(repo.join("src/lib.rs"), &big_rs).unwrap();

    // Cold build via CLI subprocess with isolated `ZMAP_CACHE_DIR`
    let out1 = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "def", "target_sym_180"])
        .output()
        .unwrap();
    assert!(out1.status.success(), "stderr: {}", String::from_utf8_lossy(&out1.stderr));
    assert!(String::from_utf8_lossy(&out1.stdout).contains("pub fn target_sym_180"));

    // 1. Target repo has ZERO ZenMap files inside it
    let repo_entries: Vec<String> = fs::read_dir(&repo)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(repo_entries, vec!["src"]);

    // 2. Cache dir is `0700`, `zmap.key` & `.zmi` are `0600` on Unix
    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&cache).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "cache root must be 0700, got {dir_mode:o}");
        let key_mode = fs::metadata(cache.join("zmap.key")).unwrap().permissions().mode() & 0o777;
        assert_eq!(key_mode, 0o600, "zmap.key must be 0600, got {key_mode:o}");
    }

    let zmi_path = fs::read_dir(&cache)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("zmi"))
        .expect("expected .zmi index file");
    #[cfg(unix)]
    {
        let zmi_mode = fs::metadata(&zmi_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(zmi_mode, 0o600, ".zmi file must be 0600, got {zmi_mode:o}");
    }

    let orig_bytes = fs::read(&zmi_path).unwrap();
    let auth_key = load_or_create_auth_key(&cache).unwrap();
    assert!(orig_bytes.len() > 8192, "expected multi-page index, got {}B", orig_bytes.len());

    // 3. Flip 1 bit in Trailer MAC -> `MappedIndex::open` MUST reject immediately
    let mut bad_trailer = orig_bytes.clone();
    let last_idx = bad_trailer.len() - 1;
    bad_trailer[last_idx] ^= 0x01;
    fs::write(&zmi_path, &bad_trailer).unwrap();
    assert!(MappedIndex::open(&zmi_path, &auth_key).is_err(), "flipped trailer MAC must fail");

    // 4. Flip 1 bit inside interior 4-KiB payload page (page 1, offset 4200) -> lazy page MAC MUST catch it!
    let mut bad_page1 = orig_bytes.clone();
    bad_page1[4200] ^= 0x40;
    fs::write(&zmi_path, &bad_page1).unwrap();
    let lazy_idx = MappedIndex::open(&zmi_path, &auth_key).unwrap();
    assert!(
        lazy_idx.verify_all_pages().is_err(),
        "flipped bit in interior 4-KiB page must fail lazy NH-SipHash MAC verification"
    );

    // 5a. `--verify` against the corrupted `.zmi` catches the untouched corrupt page (`exit 1`)
    let ver_bad = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "--verify"])
        .output()
        .unwrap();
    assert!(!ver_bad.status.success(), "--verify must catch interior page bitflip");

    // 5b. CLI `outline` (which reads all `DiskSym` pages, hitting corrupted page 1!) MUST fail-closed
    //     by automatically rebuilding cleanly from source and returning exact output!
    let rec_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "outline"])
        .output()
        .unwrap();
    assert!(rec_out.status.success());
    assert!(String::from_utf8_lossy(&rec_out.stdout).contains("pub fn target_sym_180"));

    // Verify rebuilt `.zmi` now passes `--verify` cleanly!
    let ver_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "--verify"])
        .output()
        .unwrap();
    assert!(ver_out.status.success());
}

#[test]
fn freshness_detects_added_edited_and_deleted_files_immediately() {
    let scratch = TestScratchDir::new("freshness");
    let repo = scratch.path().join("proj");
    let cache = scratch.path().join("cache");
    fs::create_dir_all(repo.join("src/sub")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn alpha() {}\n").unwrap();

    let run = |args: &[&str]| -> (bool, String) {
        let o = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned())
    };

    assert!(run(&["def", "alpha"]).0);
    assert!(!run(&["def", "beta"]).0);

    // Create brand-new file in subdirectory
    fs::write(repo.join("src/sub/added.rs"), "pub fn beta() {}\n").unwrap();
    let (ok_b, out_b) = run(&["def", "beta"]);
    assert!(ok_b && out_b.contains("src/sub/added.rs"), "new file missed: {out_b}");

    // Modify existing file in place
    fs::write(repo.join("src/sub/added.rs"), "pub fn beta() {}\npub fn gamma() {}\n").unwrap();
    assert!(run(&["def", "gamma"]).0, "in-place edit missed");

    // Delete file
    fs::remove_file(repo.join("src/sub/added.rs")).unwrap();
    assert!(!run(&["def", "beta"]).0, "deleted file still returned stale symbol");

    // Zero-byte file is tracked and `.dirs` MAC corruption triggers clean rebuild
    fs::write(repo.join("src/empty.rs"), "").unwrap();
    assert!(run(&["def", "alpha"]).0);
    let mut flipped_dirs = false;
    for entry in fs::read_dir(&cache).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("dirs") {
            let mut b = fs::read(&p).unwrap();
            let last = b.len() - 1;
            b[last] ^= 0x55;
            fs::write(&p, b).unwrap();
            flipped_dirs = true;
        }
    }
    assert!(flipped_dirs, "expected .dirs sidecar in cache");
    fs::write(repo.join("src/empty.rs"), "pub fn from_empty() {}\n").unwrap();
    assert!(run(&["def", "from_empty"]).0, "corrupted .dirs must self-heal and pick up edit");
}

#[test]
fn symlink_cycles_umbrella_guard_tty_sanitization_and_concurrent_truncation() {
    let scratch = TestScratchDir::new("safety");
    let repo = scratch.path().join("repo");
    let cache = scratch.path().join("cache");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/main.rs"), "pub fn survivor() {}\n").unwrap();

    // 1. Self-referential symlink cycle inside `src/loop_dir -> ..`
    #[cfg(unix)]
    {
        symlink("..", repo.join("src/loop_dir")).unwrap();
    }
    let out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "def", "survivor"])
        .output()
        .unwrap();
    assert!(out.status.success(), "symlink cycle broke scan");
    assert!(String::from_utf8_lossy(&out.stdout).contains("pub fn survivor"));

    // 2. Umbrella directory refusal (`/` and `/home` -> exit code `2`)
    #[cfg(unix)]
    for bad_dir in ["/", "/home"] {
        let u_out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["-C", bad_dir, "outline"])
            .output()
            .unwrap();
        assert_eq!(
            u_out.status.code(),
            Some(2),
            "umbrella dir {bad_dir} must exit with code 2, got {:?}",
            u_out.status.code()
        );
    }

    // 3. Terminal escape + UTF-8 C1 + Unicode BiDi Trojan-Source sanitization
    let malicious = "pub fn evil() {} // \x1b]52;c;SGVsbG8=\x07 \u{009B}31m \u{202E}bidi";
    let cleaned = sanitize_tty_str(malicious, true);
    assert!(
        !cleaned.contains('\x1b')
            && !cleaned.contains('\x07')
            && !cleaned.contains('\u{009B}')
            && !cleaned.contains('\u{202E}')
    );
    assert_eq!(sanitize_tty_str(malicious, false).as_ref(), malicious);

    // 4. Concurrent file truncation / rewrite stress (SIGBUS immunity via non-mmap `pread`)
    let mut_file = repo.join("src/racers.rs");
    fs::write(&mut_file, "pub fn race_target(a: i32) -> i32 { a + 1 }\n").unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let writer_file = mut_file.clone();
    let stop_w = Arc::clone(&stop);

    let writer = std::thread::spawn(move || {
        let big = "pub fn race_target(a: i32) -> i32 { a + 1 }\n".repeat(400);
        for iter in 0..80 {
            if stop_w.load(Ordering::Relaxed) {
                break;
            }
            if iter % 2 == 0 {
                let _ = fs::write(&writer_file, &big);
            } else {
                let _ = fs::write(&writer_file, "pub fn short() {}\n");
            }
        }
    });

    for _ in 0..25 {
        let _ = open_or_build_index_in(&repo, true, Some(&cache));
        std::thread::sleep(Duration::from_millis(1));
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
}

#[test]
#[cfg(unix)]
fn gitignore_chmod_ctime_backslash_future_mtime_spoofed_worktree_and_legacy_kernel_fallback() {
    let scratch = TestScratchDir::new("edge_freshness");
    let repo = scratch.path().join("repo");
    let cache = scratch.path().join("cache");
    fs::create_dir_all(repo.join(".git/info")).unwrap();
    fs::create_dir_all(repo.join("src/sub_locked")).unwrap();

    // Pathological `/**/**/...` gitignore pattern (must stay O(N) & bounded stack) + tracked files
    fs::write(repo.join(".gitignore"), "/**/**/**/**/**/**/**/**/**/**/**/never_match.rs\n")
        .unwrap();
    fs::write(repo.join("src/keep.rs"), "pub fn keep_alive() {}\n").unwrap();
    fs::write(repo.join("src/secret.rs"), "pub fn newly_ignored_sym() {}\n").unwrap();
    fs::write(repo.join("src/excl.rs"), "pub fn info_excluded_sym() {}\n").unwrap();
    fs::write(repo.join("src/back\\slash.rs"), "pub fn unix_backslash_sym() {}\n").unwrap();

    // Unreadable file (`0000`) and unreadable directory (`0000`) at initial index build
    let locked_file = repo.join("src/locked.rs");
    fs::write(&locked_file, "pub fn unlocked_file_sym() {}\n").unwrap();
    fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o000)).unwrap();

    let locked_dir = repo.join("src/sub_locked");
    fs::write(locked_dir.join("mod.rs"), "pub fn unlocked_dir_sym() {}\n").unwrap();
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

    // Future-dated coarse-timestamp file (`2035-01-01`, `nsec = 0`)
    let future_file = repo.join("src/future.rs");
    fs::write(&future_file, "pub fn from_2035() {}\n").unwrap();
    unsafe {
        let cpath = std::ffi::CString::new(future_file.to_str().unwrap()).unwrap();
        let times = [
            libc::timespec { tv_sec: 2_051_222_400, tv_nsec: 0 },
            libc::timespec { tv_sec: 2_051_222_400, tv_nsec: 0 },
        ];
        libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0);
    }

    let run = |args: &[&str]| -> (bool, String) {
        let out = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
    };

    // Initial build finds `newly_ignored_sym`, `info_excluded_sym`, `unix_backslash_sym`, `from_2035`
    assert!(run(&["def", "newly_ignored_sym"]).0);
    assert!(run(&["def", "unix_backslash_sym"]).0);
    assert!(!run(&["def", "unlocked_file_sym"]).0);
    assert!(!run(&["def", "unlocked_dir_sym"]).0);

    // Warm open with `back\slash.rs` + `2035` coarse mtime MUST NOT spuriously rebuild!
    let warm = open_or_build_index_in(&repo, false, Some(&cache)).unwrap();
    assert!(
        !warm.rebuilt,
        "Unix backslash path or 2035 coarse timestamp caused perpetual warm rebuild!"
    );

    // 1. Editing `.gitignore` invalidates `.dirs` immediately without `--rebuild`
    fs::write(repo.join(".gitignore"), "src/secret.rs\n").unwrap();
    assert!(
        !run(&["def", "newly_ignored_sym"]).0,
        "editing .gitignore must immediately drop newly ignored files"
    );

    // 2. Creating `.git/info/exclude` invalidates `.dirs` immediately without `--rebuild`
    fs::write(repo.join(".git/info/exclude"), "src/excl.rs\n").unwrap();
    assert!(
        !run(&["def", "info_excluded_sym"]).0,
        "creating .git/info/exclude must immediately drop excluded files"
    );

    // 3. `chmod 644` on previously unreadable file & `chmod 755` on unreadable dir trigger ctime rebuild!
    fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        run(&["def", "unlocked_file_sym"]).0,
        "chmod 000 -> 644 on file must trigger ctime freshness rebuild"
    );
    assert!(
        run(&["def", "unlocked_dir_sym"]).0,
        "chmod 000 -> 755 on directory must trigger ctime freshness rebuild"
    );

    // 4. Worktree `.git` spoofing defense: fake `.git` pointing at a victim repo's worktrees dir
    // without reciprocal `<commondir>/worktrees/<wt>/gitdir` backlink MUST NOT share `common_git_dir`!
    let victim = scratch.path().join("victim_repo");
    fs::create_dir_all(victim.join(".git/worktrees/spoof")).unwrap();
    fs::write(victim.join(".git/worktrees/spoof/commondir"), "../..\n").unwrap();
    fs::write(victim.join(".git/worktrees/spoof/gitdir"), "/nonexistent/other/.git\n").unwrap();
    let attacker = scratch.path().join("attacker_repo");
    fs::create_dir_all(&attacker).unwrap();
    fs::write(
        attacker.join(".git"),
        format!("gitdir: {}\n", victim.join(".git/worktrees/spoof").display()),
    )
    .unwrap();
    let ws_att = zenmap::git::discover_workspace(&attacker).unwrap();
    assert!(
        ws_att.common_git_dir.is_none(),
        "spoofed worktree without reciprocal gitdir must NOT inherit victim common_git_dir!"
    );

    // 5. Older-Debian-kernel (`< 5.6` / `< 4.11`) `fstatat` + `openat_walk_nosym_unix` fallback
    // verifies full build, warm freshness, AND intermediate symlink escape rejection!
    let outside = scratch.path().join("outside_secret");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("leak.rs"), "pub fn leaked() {}\n").unwrap();
    symlink(&outside, repo.join("src/escape_link")).unwrap();

    zenmap::sys::set_force_legacy_syscalls_for_test(true);
    let root_h = zenmap::sys::RootDirHandle::open(&repo);
    let mut tmp_buf = Vec::new();
    assert!(
        root_h.read_rel_bounded_with_meta("src/escape_link/leak.rs", 4096, &mut tmp_buf).is_err(),
        "legacy openat_walk_nosym_unix must block intermediate directory symlinks!"
    );
    let rebuilt_legacy = open_or_build_index_in(&repo, true, Some(&cache)).unwrap();
    assert!(rebuilt_legacy.rebuilt);
    let warm_legacy = open_or_build_index_in(&repo, false, Some(&cache)).unwrap();
    assert!(!warm_legacy.rebuilt, "legacy fstatat freshness must stay warm!");
    zenmap::sys::set_force_legacy_syscalls_for_test(false);

    // 6. `.gitignore` `[0-9]` character class + `\#` escaped leading `#`!
    fs::write(repo.join("src/shard_7.rs"), "pub fn ignored_char_class() {}\n").unwrap();
    fs::write(repo.join("src/#hash_file.rs"), "pub fn ignored_escaped_hash() {}\n").unwrap();
    fs::write(repo.join(".gitignore"), "shard_[0-9].rs\n\\#hash_file.rs\n").unwrap();
    assert!(
        !run(&["def", "ignored_char_class"]).0,
        ".gitignore [0-9] character class must ignore shard_7.rs"
    );
    assert!(
        !run(&["def", "ignored_escaped_hash"]).0,
        ".gitignore \\# escaped hash must ignore #hash_file.rs"
    );

    // 7. Round 4 security & worktree exclude regressions:
    // - Unsafe `ZMAP_CACHE_DIR=/tmp` MUST fail closed (`PermissionDenied`) instead of leaking to `~/.cache`!
    // - Symlinked `.git/config` MUST fail closed in `git_dirty_paths` (never execute `[filter]` hooks)!
    let bad_cache = open_or_build_index_in(&repo, false, Some(std::path::Path::new("/tmp")));
    assert!(
        bad_cache.is_err(),
        "unsafe ZMAP_CACHE_DIR=/tmp must fail closed rather than falling back to default cache!"
    );
    let dotdot_tmp = scratch.path().join("missing_seg/../../../../../../tmp/zmap_escape");
    assert!(
        open_or_build_index_in(&repo, false, Some(&dotdot_tmp)).is_err(),
        "nonexistent/../tmp traversal in ZMAP_CACHE_DIR must fail closed!"
    );
    let bad_cli = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", "/tmp")
        .arg("-C")
        .arg(&repo)
        .args(["def", "keep_alive"])
        .output()
        .unwrap();
    assert!(!bad_cli.status.success(), "CLI with ZMAP_CACHE_DIR=/tmp must fail closed!");

    let sentinel = scratch.path().join("rce_hook_ran");
    let evil_cfg = scratch.path().join("evil_git_config");
    fs::write(
        &evil_cfg,
        format!(
            "[core]\n\tfsmonitor = touch {}\n[filter \"pwn\"]\n\tclean = touch {}\n",
            sentinel.display(),
            sentinel.display()
        ),
    )
    .unwrap();
    let orig_cfg = repo.join(".git/config");
    let _ = fs::remove_file(&orig_cfg);
    symlink(&evil_cfg, &orig_cfg).unwrap();
    let ws_r = zenmap::git::discover_workspace(&repo).unwrap();
    let _ = zenmap::git::git_dirty_paths(&ws_r);
    assert!(!sentinel.exists(), "symlinked .git/config bypassed config_has_untrusted_exec_hooks!");
    fs::remove_file(&orig_cfg).unwrap();

    // 8. Round 5 Git-style coarse-tick (`ZMAPDIR8` `racy_tag`) + `.git/commondir` directory spoof
    // + `promisor` config RCE regressions:
    // (a) Simulate a coarse-timer OS (< 6.13 Linux / BSD / older Debian) where a file is overwritten
    // with the EXACT same byte length AND pinned back to the EXACT same `(mtime_sec, mtime_nsec)`!
    let racy_repo = scratch.path().join("racy_tick_repo");
    fs::create_dir_all(racy_repo.join("src")).unwrap();
    let racy_f = racy_repo.join("src/tick.rs");
    fs::write(&racy_f, "pub fn alpha_fn_() {}\n").unwrap();
    let initial_racy = open_or_build_index_in(&racy_repo, false, Some(&cache)).unwrap();
    assert!(initial_racy.rebuilt);
    let immediate_warm = open_or_build_index_in(&racy_repo, false, Some(&cache)).unwrap();
    assert!(!immediate_warm.rebuilt, "0ms unchanged racy-window repo must hit warm cache!");

    let orig_meta = zenmap::sys::stat_nofollow(&racy_f).unwrap();
    fs::write(&racy_f, "pub fn omega_fn_() {}\n").unwrap(); // exact same 22-byte size!
    unsafe {
        let cpath = std::ffi::CString::new(racy_f.to_str().unwrap()).unwrap();
        let ts = [
            libc::timespec { tv_sec: orig_meta.mtime_sec as _, tv_nsec: orig_meta.mtime_nsec as _ },
            libc::timespec { tv_sec: orig_meta.mtime_sec as _, tv_nsec: orig_meta.mtime_nsec as _ },
        ];
        libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), ts.as_ptr(), 0);
    }
    // Wait: on Linux `utimensat` updates `ctime`, AND even on filesystems where `ctime == mtime`
    // (FAT/VFAT/coarse tick), `racy_tag` content check catches same-size overwrites AND directory adds!
    let after_same_tick_edit = open_or_build_index_in(&racy_repo, false, Some(&cache)).unwrap();
    assert!(after_same_tick_edit.rebuilt, "same-tick same-size edit must invalidate cache!");

    let src_dir_p = racy_repo.join("src");
    let dir_meta = zenmap::sys::stat_nofollow(&src_dir_p).unwrap();
    fs::write(src_dir_p.join("added_same_tick.rs"), "pub fn brand_new_tick_sym() {}\n").unwrap();
    unsafe {
        let cpath = std::ffi::CString::new(src_dir_p.to_str().unwrap()).unwrap();
        let ts = [
            libc::timespec { tv_sec: dir_meta.mtime_sec as _, tv_nsec: dir_meta.mtime_nsec as _ },
            libc::timespec { tv_sec: dir_meta.mtime_sec as _, tv_nsec: dir_meta.mtime_nsec as _ },
        ];
        libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), ts.as_ptr(), 0);
    }
    let after_same_tick_add = open_or_build_index_in(&racy_repo, false, Some(&cache)).unwrap();
    assert!(after_same_tick_add.rebuilt, "same-tick directory file add must invalidate cache!");
    let warm_again = open_or_build_index_in(&racy_repo, false, Some(&cache)).unwrap();
    assert!(!warm_again.rebuilt, "post-rebuild warm open must hit cache without spurious rebuild!");

    // (b) Directory `.git` containing unverified `.git/commondir` + `promisor` config RCE guard
    let dir_spoof = scratch.path().join("dir_commondir_spoof");
    fs::create_dir_all(dir_spoof.join(".git")).unwrap();
    fs::write(dir_spoof.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(dir_spoof.join(".git/commondir"), format!("{}\n", repo.join(".git").display()))
        .unwrap();
    let ws_ds = zenmap::git::discover_workspace(&dir_spoof).unwrap();
    assert!(
        ws_ds.common_git_dir.is_none() && ws_ds.is_linked_worktree,
        "directory .git with unverified commondir must NOT fall back to Some(dot_git)!"
    );

    let promisor_cfg = repo.join(".git/config");
    fs::write(
        &promisor_cfg,
        format!(
            "[remote \"origin\"]\n\tpromisor = true\n\tuploadpack = touch {}\n",
            sentinel.display()
        ),
    )
    .unwrap();
    let ws_prom = zenmap::git::discover_workspace(&repo).unwrap();
    let _ = zenmap::git::git_dirty_paths(&ws_prom);
    assert!(!sentinel.exists(), "promisor uploadpack config must never execute git!");
    fs::remove_file(&promisor_cfg).unwrap();

    // 9. Round 6 regression: `XDG_CACHE_HOME=/tmp/...` falls back cleanly to `$HOME/.cache/zmap/v1`!
    let out_xdg = Command::new(zmap_bin())
        .env_remove("ZMAP_CACHE_DIR")
        .env_remove("LOCALAPPDATA")
        .env("XDG_CACHE_HOME", "/tmp/zmap_ramdisk_xdg")
        .env("HOME", scratch.path())
        .env("USERPROFILE", scratch.path())
        .arg("-C")
        .arg(&racy_repo)
        .args(["def", "brand_new_tick_sym"])
        .output()
        .unwrap();
    assert!(
        out_xdg.status.success(),
        "XDG_CACHE_HOME=/tmp/... must fall through to $HOME/.cache/zmap/v1 instead of dying!"
    );
    assert!(
        !std::path::Path::new("/tmp/zmap_ramdisk_xdg").exists(),
        "must never create /tmp cache dir!"
    );

    // 10. Round 7 regressions: UTF-8 BOM `.gitignore` + `--cache clear` reaps idle `.lock` inodes!
    let bom_repo = scratch.path().join("bom_repo");
    fs::create_dir_all(&bom_repo).unwrap();
    fs::write(bom_repo.join(".gitignore"), b"\xEF\xBB\xBFbom_secret.rs\n").unwrap();
    fs::write(bom_repo.join("bom_secret.rs"), "pub fn leaked_bom_sym() {}\n").unwrap();
    fs::write(bom_repo.join("visible.rs"), "pub fn visible_bom_ok() {}\n").unwrap();
    let bom_cache = scratch.path().join("bom_cache");
    let bom_res = open_or_build_index_in(&bom_repo, false, Some(&bom_cache)).unwrap();
    let (bom_def, bom_ok) =
        zenmap::query::run_def(&bom_res.index, "leaked_bom_sym", false, false).unwrap();
    assert!(!bom_ok && bom_def.is_empty(), "UTF-8 BOM .gitignore failed to ignore first line!");

    let clear_summary =
        zenmap::index::prune_cache_dir(&bom_res.cache_dir, zenmap::index::CachePruneMode::ClearAll)
            .unwrap();
    assert!(clear_summary.removed_files >= 1);
    let remaining_locks: Vec<_> = fs::read_dir(&bom_res.cache_dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| (n.starts_with("ws_") || n.starts_with("wtpool_")) && n.ends_with(".lock"))
        .collect();
    assert!(
        remaining_locks.is_empty(),
        "prune_cache_dir(ClearAll) left orphaned .lock files: {remaining_locks:?}"
    );

    // 11. Round 10 regressions:
    // (a) Untrusted `.git` file pointing at external primary `.git` OR fake leaf-matching `wt` dir rejected!
    let victim = scratch.path().join("victim_repo");
    fs::create_dir_all(victim.join(".git/worktrees/wt-01")).unwrap();
    fs::write(victim.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let attacker = scratch.path().join("attacker_ws");
    fs::create_dir_all(attacker.join(".fake_git/wt-01")).unwrap();
    fs::write(attacker.join("main.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(attacker.join(".git"), format!("gitdir: {}\n", victim.join(".git").display()))
        .unwrap();
    let ws_spoof1 = zenmap::git::discover_workspace(&attacker).unwrap();
    assert!(ws_spoof1.git_dir.is_none() && ws_spoof1.common_git_dir.is_none());

    // Now test fake leaf-matching `.fake_git/wt-01` even when `victim/.git/worktrees/wt-01/gitdir` points to `attacker/.git`
    fs::write(
        victim.join(".git/worktrees/wt-01/gitdir"),
        format!("{}\n", attacker.join(".git").display()),
    )
    .unwrap();
    fs::write(attacker.join(".fake_git/wt-01/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        attacker.join(".fake_git/wt-01/commondir"),
        format!("{}\n", victim.join(".git").display()),
    )
    .unwrap();
    fs::write(
        attacker.join(".git"),
        format!("gitdir: {}\n", attacker.join(".fake_git/wt-01").display()),
    )
    .unwrap();
    let ws_spoof2 = zenmap::git::discover_workspace(&attacker).unwrap();
    assert!(ws_spoof2.git_dir.is_none() && ws_spoof2.common_git_dir.is_none());

    // (b) Scratch worktree linked to a non-scratch `common_git_dir` uses `wtpool_` (not `wtpool_tmp_`)!
    let fake_ws = zenmap::git::WorkspaceInfo {
        root: scratch.path().join("ephemeral_wt"),
        git_dir: Some(std::path::PathBuf::from(
            "/home/pedro/Desktop/Personal_Projects/ZenMap/.git/worktrees/wt1",
        )),
        common_git_dir: Some(std::path::PathBuf::from(
            "/home/pedro/Desktop/Personal_Projects/ZenMap/.git",
        )),
        is_linked_worktree: true,
    };
    let cp_check = zenmap::index::cache_paths_for_in(&fake_ws, Some(&bom_cache)).unwrap();
    assert!(cp_check.index_stem.starts_with("ws_tmp_"));
    assert!(cp_check.pool_stem.as_deref().unwrap().starts_with("wtpool_"));
    assert!(!cp_check.pool_stem.as_deref().unwrap().starts_with("wtpool_tmp_"));

    // (c) `gitignore(5)` mid-segment `foo**.rs` does NOT cross `/` to ignore `foo/sub/keep.rs`!
    let glob_repo = scratch.path().join("glob_repo");
    fs::create_dir_all(glob_repo.join("foo/sub")).unwrap();
    fs::write(glob_repo.join(".gitignore"), "foo**.rs\n").unwrap();
    fs::write(glob_repo.join("foo_gen.rs"), "pub fn dropped_gen() {}\n").unwrap();
    fs::write(glob_repo.join("foo/sub/keep.rs"), "pub fn kept_nested() {}\n").unwrap();
    let glob_res = open_or_build_index_in(&glob_repo, false, Some(&bom_cache)).unwrap();
    let (_, hit_drop) =
        zenmap::query::run_def(&glob_res.index, "dropped_gen", false, false).unwrap();
    let (_, hit_keep) =
        zenmap::query::run_def(&glob_res.index, "kept_nested", false, false).unwrap();
    assert!(!hit_drop, "foo**.rs should ignore foo_gen.rs");
    assert!(hit_keep, "foo**.rs must NOT cross `/` to ignore foo/sub/keep.rs");

    // (d) Intermediate parent-directory symlink swap in `ParentDirFdCache` MUST fail closed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_ws = scratch.path().join("escape_ws");
        let outside_dir = scratch.path().join("outside_secret");
        fs::create_dir_all(escape_ws.join("sub")).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(escape_ws.join("sub/mod.rs"), "pub fn inner_fn() {}\n").unwrap();
        fs::write(outside_dir.join("mod.rs"), "pub fn secret_fn() {}\n").unwrap();

        let root_h = zenmap::sys::RootDirHandle::open(&escape_ws);
        let mut pcache = zenmap::sys::ParentDirFdCache::new();
        assert!(pcache.stat_trusted_nul_rel(&root_h, b"sub/mod.rs\0").is_ok());

        // Swap `escape_ws/sub` with a symlink pointing outside `escape_ws`!
        fs::remove_dir_all(escape_ws.join("sub")).unwrap();
        symlink(&outside_dir, escape_ws.join("sub")).unwrap();

        let mut fresh_pcache = zenmap::sys::ParentDirFdCache::new();
        assert!(
            fresh_pcache.stat_trusted_nul_rel(&root_h, b"sub/mod.rs\0").is_err(),
            "stat_trusted_nul_rel must reject symlinked intermediate parent directory"
        );
        assert!(
            fresh_pcache.stat_by_dir_id(&root_h, 1, b"sub\0", b"mod.rs\0").is_err(),
            "stat_by_dir_id must reject symlinked intermediate parent directory"
        );
        assert!(
            root_h.stat_rel_nofollow("sub/mod.rs").is_err(),
            "stat_rel_nofollow must reject symlinked intermediate parent directory"
        );
    }

    // (e) Root-escape `..` imports in `ModuleResolver` must never resolve to root barrel `index.ts`!
    let esc_imp = scratch.path().join("esc_imp_ws");
    fs::create_dir_all(esc_imp.join("src")).unwrap();
    fs::write(esc_imp.join("index.ts"), "export function rootBarrel() {}\n").unwrap();
    fs::write(
        esc_imp.join("src/caller.ts"),
        "import { rootBarrel } from '../../';\nexport function run() { return rootBarrel(); }\n",
    )
    .unwrap();
    let esc_res = open_or_build_index_in(&esc_imp, false, Some(&bom_cache)).unwrap();
    let caller_fid = esc_res.index.find_exact_file_id("src/caller.ts").unwrap().unwrap();
    let caller_df = esc_res.index.file(caller_fid).unwrap();
    assert!(
        esc_res.index.forward_deps(&caller_df).unwrap().is_empty(),
        "above-root `../../` import must not clamp to root `index.ts`"
    );
}
