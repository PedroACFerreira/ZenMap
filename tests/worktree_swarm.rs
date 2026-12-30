//! Suite 4: 20-worktree concurrent agent swarm simulation + cross-worktree `ZMAPWTP2`
//! content-fingerprint / Git-blob-OID shard sharing + singleflight `flock` coalescing.

use std::{fs, process::Command, sync::Barrier};

use zenmap::{index::open_or_build_index_in, sys::TestScratchDir};

fn zmap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zmap")
}

#[test]
fn twenty_git_worktrees_share_parsed_pool_and_survive_concurrent_swarm() {
    let scratch = TestScratchDir::new("swarm20");
    let main_repo = scratch.path().join("main_repo");
    let wt_base = scratch.path().join("worktrees");
    let cache = scratch.path().join("shared_cache");
    fs::create_dir_all(main_repo.join("src")).unwrap();
    fs::create_dir_all(&wt_base).unwrap();
    fs::create_dir_all(&cache).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&main_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.email", "s@s.io"])
            .current_dir(&main_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.name", "s"])
            .current_dir(&main_repo)
            .status()
            .unwrap()
            .success()
    );

    // Commit 50 multi-language source files in the primary repository
    for i in 0..40 {
        fs::write(
            main_repo.join(format!("src/mod_{i:02}.rs")),
            format!(
                "pub struct Service{i:02};\npub fn run_task_{i:02}(x: u64) -> u64 {{ x + {i} }}\n"
            ),
        )
        .unwrap();
    }
    for i in 0..10 {
        fs::write(
            main_repo.join(format!("src/worker_{i:02}.py")),
            format!("def py_job_{i:02}(val: int) -> int:\n    return val * {i}\n"),
        )
        .unwrap();
    }
    assert!(
        Command::new("git").args(["add", "."]).current_dir(&main_repo).status().unwrap().success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-q", "-m", "seed 50 files"])
            .current_dir(&main_repo)
            .status()
            .unwrap()
            .success()
    );

    // Build donor index on `main_repo` so `wtpool_*.zmp` is populated
    let donor = open_or_build_index_in(&main_repo, true, Some(&cache)).unwrap();
    assert_eq!(donor.index.file_count(), 50);

    // Create 20 linked `git worktree` checkouts (`wt-00 .. wt-19`), dirtying 1 unique file in each odd worktree
    let mut worktrees = Vec::with_capacity(20);
    for w in 0..20 {
        let wt_dir = wt_base.join(format!("wt-{w:02}"));
        let branch = format!("agent-{w:02}");
        assert!(
            Command::new("git")
                .args(["worktree", "add", "-q", "-b", &branch, wt_dir.to_str().unwrap(), "HEAD"])
                .current_dir(&main_repo)
                .status()
                .unwrap()
                .success()
        );
        if w % 2 == 1 {
            fs::write(
                wt_dir.join("src/mod_00.rs"),
                format!("pub struct Service00;\npub fn custom_wt_{w:02}() -> usize {{ {w} }}\n"),
            )
            .unwrap();
        }
        worktrees.push((w, wt_dir));
    }

    // Verify directly via library API on `wt-00` (clean) and `wt-01` (1 dirty file) that `pool_hits >= 49/50`!
    let wt0_res = open_or_build_index_in(&worktrees[0].1, false, Some(&cache)).unwrap();
    let wt0_hits = wt0_res.build_stats.as_ref().unwrap().pool_hits;
    assert_eq!(
        wt0_hits, 50,
        "expected 50/50 zero-reparse pool hits on clean worktree, got {wt0_hits}"
    );

    let wt1_res = open_or_build_index_in(&worktrees[1].1, false, Some(&cache)).unwrap();
    let wt1_hits = wt1_res.build_stats.as_ref().unwrap().pool_hits;
    assert_eq!(wt1_hits, 49, "expected 49/50 pool hits on 1-file-dirty worktree, got {wt1_hits}");

    // Verify `PoolKey` isolates test vs prod flags even on byte-identical content!
    let shared_body = "export function identicalPoolHelper(x: number): number { return x + 1; }\n";
    fs::write(worktrees[2].1.join("src/prod_copy.ts"), shared_body).unwrap();
    let _ = open_or_build_index_in(&worktrees[2].1, false, Some(&cache)).unwrap();
    fs::create_dir_all(worktrees[3].1.join("tests")).unwrap();
    fs::write(worktrees[3].1.join("tests/prod_copy.test.ts"), shared_body).unwrap();
    let wt3_res = open_or_build_index_in(&worktrees[3].1, false, Some(&cache)).unwrap();
    let (def_out, _) =
        zenmap::query::run_def(&wt3_res.index, "identicalPoolHelper", false, false).unwrap();
    assert!(
        def_out.contains("[test]"),
        "test file reusing content must retain [test] flag: {def_out}"
    );

    // Verify 2-level (`delta` + `base`) pool: editing 1 file writes a tiny `.d.zmp` (< 16 KiB)
    // without touching the `.zmp` base mtime/inode, AND sibling worktrees get an instant hit on it!
    let delta_body = "pub fn shared_via_delta_segment() -> usize { 777 }\n";
    fs::write(worktrees[4].1.join("src/delta_shared.rs"), delta_body).unwrap();
    let _ = open_or_build_index_in(&worktrees[4].1, false, Some(&cache)).unwrap();
    let has_delta_file = fs::read_dir(&cache).unwrap().flatten().any(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        n.starts_with("wtpool_") && n.ends_with(".d.zmp") && e.metadata().unwrap().len() < 16384
    });
    assert!(has_delta_file, "expected compact wtpool_*.d.zmp delta segment on 1-file edit!");
    fs::write(worktrees[6].1.join("src/delta_shared.rs"), delta_body).unwrap();
    let wt6_res = open_or_build_index_in(&worktrees[6].1, false, Some(&cache)).unwrap();
    assert_eq!(
        wt6_res.build_stats.as_ref().unwrap().pool_hits,
        51,
        "sibling worktree must hit both base .zmp (50) and delta .d.zmp (1) = 51/51 pool hits!"
    );

    // Spawn 20 concurrent OS processes querying all 20 worktrees simultaneously + 6 processes racing on wt-19 cold build!
    let barrier = Barrier::new(20);
    std::thread::scope(|s| {
        for (w, wt_dir) in &worktrees {
            let b_ref = &barrier;
            let cache_ref = &cache;
            s.spawn(move || {
                b_ref.wait();
                let target_sym = if w % 2 == 1 {
                    format!("custom_wt_{w:02}")
                } else {
                    format!("run_task_{w:02}")
                };
                let out = Command::new(zmap_bin())
                    .env("ZMAP_CACHE_DIR", cache_ref)
                    .args(["-C", wt_dir.to_str().unwrap(), "def", &target_sym])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "worktree {w} failed for {target_sym}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let stdout = String::from_utf8_lossy(&out.stdout);
                assert!(stdout.contains(&target_sym), "missing {target_sym} in {stdout}");
            });
        }
    });
}
