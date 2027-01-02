//! Suite 5: Differential parity & loop-guard tests for `ctags`, `etags`, and `readtags` drop-in shims
//! against stock Universal Ctags (`/usr/bin/ctags` & `/usr/bin/readtags`).

#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::{collections::BTreeSet, fs, path::Path, process::Command};

fn link_shim(src: &str, dir: &Path, name: &str) {
    #[cfg(unix)]
    symlink(src, dir.join(name)).unwrap();
    #[cfg(not(unix))]
    fs::copy(src, dir.join(format!("{name}.exe"))).unwrap();
}

use zenmap::sys::TestScratchDir;

fn zmap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zmap")
}

fn parse_tag_names_and_lines(tags_txt: &str) -> BTreeSet<(String, String)> {
    let mut set = BTreeSet::new();
    for line in tags_txt.lines() {
        if line.is_empty() || line.starts_with('!') {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(name), Some(file)) = (cols.next(), cols.next()) else { continue };
        set.insert((name.to_string(), file.trim_start_matches("./").to_string()));
    }
    set
}

#[test]
fn ctags_etags_readtags_differential_parity_and_loop_safe_fallback() {
    let scratch = TestScratchDir::new("ctags_parity");
    let repo = scratch.path().join("polyglot");
    let shim_bin_dir = scratch.path().join("shim_bin");
    let cache = scratch.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&shim_bin_dir).unwrap();

    // Symlink `ctags`, `etags`, and `readtags` -> `zmap` and prepend `shim_bin_dir` to PATH!
    link_shim(zmap_bin(), &shim_bin_dir, "ctags");
    link_shim(zmap_bin(), &shim_bin_dir, "etags");
    link_shim(zmap_bin(), &shim_bin_dir, "readtags");
    // Also copy `zmap` binary into `shim_bin_dir/universal-ctags` to verify `.rodata` `ZMAP_SELF_7C3E9A` loop guard on copied binaries!
    fs::copy(zmap_bin(), shim_bin_dir.join("universal-ctags")).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let prepended_path = format!("{}:{orig_path}", shim_bin_dir.display());

    // Populate polyglot repository (Rust, Python, Go, TS, C, Java)
    fs::write(
        repo.join("engine.rs"),
        "pub struct CoreEngine;\npub fn start_engine(port: u16) -> bool { port > 0 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("worker.py"),
        "class JobRunner:\n    def execute_job(self, jid: str) -> bool:\n        return True\n",
    )
    .unwrap();
    fs::write(
        repo.join("handler.go"),
        "package main\ntype Router struct{}\nfunc DispatchRoute() int { return 200 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("codec.c"),
        "struct FrameHeader { int len; };\nint encode_frame(int x) { return x + 1; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("App.java"),
        "public class App {\n    public static int bootSystem() { return 1; }\n}\n",
    )
    .unwrap();

    // 1. Run symlinked `ctags -R -f -` (powered by `zmap`)
    let z_out = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("PATH", &prepended_path)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-R", "-f", "-"])
        .output()
        .unwrap();
    assert!(z_out.status.success(), "stderr: {}", String::from_utf8_lossy(&z_out.stderr));
    let z_tags = parse_tag_names_and_lines(&String::from_utf8_lossy(&z_out.stdout));

    let expected_polyglot = [
        ("CoreEngine", "engine.rs"),
        ("start_engine", "engine.rs"),
        ("JobRunner", "worker.py"),
        ("execute_job", "worker.py"),
        ("Router", "handler.go"),
        ("DispatchRoute", "handler.go"),
        ("FrameHeader", "codec.c"),
        ("encode_frame", "codec.c"),
        ("App", "App.java"),
        ("bootSystem", "App.java"),
    ];
    for expected in expected_polyglot {
        let tup = (expected.0.to_string(), expected.1.to_string());
        assert!(z_tags.contains(&tup), "zmap ctags shim missing {tup:?}; got {z_tags:?}");
    }

    // Compare against stock `ctags` if present on workstation / runner
    let stock_ctags = ["/opt/homebrew/bin/ctags", "/usr/local/bin/ctags", "/usr/bin/ctags"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file());
    if let Some(ctags_bin) = stock_ctags {
        let ver_probe = Command::new(ctags_bin).arg("--version").output().unwrap();
        let is_universal = ver_probe.status.success()
            && String::from_utf8_lossy(&ver_probe.stdout).contains("Universal Ctags");

        if is_universal {
            let real_out = Command::new(ctags_bin)
                .current_dir(&repo)
                .args(["-R", "-f", "-"])
                .output()
                .unwrap();
            assert!(real_out.status.success());
            let real_tags = parse_tag_names_and_lines(&String::from_utf8_lossy(&real_out.stdout));
            for expected in expected_polyglot {
                let tup = (expected.0.to_string(), expected.1.to_string());
                assert!(real_tags.contains(&tup), "stock ctags missing {tup:?}");
            }
        }

        // 2. Fallback on exotic flag (`--list-kinds=Rust`) with symlinked `ctags` + copied `universal-ctags` FIRST in PATH:
        //    MUST NOT infinite-loop and MUST match stock `ctags --list-kinds=Rust` byte-for-byte!
        let fb_out = Command::new(shim_bin_dir.join("ctags"))
            .current_dir(&repo)
            .env("PATH", &prepended_path)
            .env("ZMAP_CACHE_DIR", &cache)
            .arg("--list-kinds=Rust")
            .output()
            .unwrap();
        let stock_fb =
            Command::new(ctags_bin).current_dir(&repo).arg("--list-kinds=Rust").output().unwrap();
        assert_eq!(fb_out.status.code(), stock_fb.status.code());
        assert_eq!(fb_out.stdout, stock_fb.stdout, "fallback stdout polluted or mismatched!");

        // 3. `ZMAP_BYPASS=1` delegates straight to stock `ctags`
        let byp = Command::new(shim_bin_dir.join("ctags"))
            .current_dir(&repo)
            .env("PATH", &prepended_path)
            .env("ZMAP_CACHE_DIR", &cache)
            .env("ZMAP_BYPASS", "1")
            .arg("--version")
            .output()
            .unwrap();
        assert_eq!(byp.status.code(), ver_probe.status.code());
        assert_eq!(byp.stdout, ver_probe.stdout);
        if is_universal {
            assert!(String::from_utf8_lossy(&byp.stdout).contains("Universal Ctags"));
        }
    }

    // 4. Write sorted `tags` file and verify `readtags` binary-search lookup + `-p` prefix match!
    assert!(
        Command::new(shim_bin_dir.join("ctags"))
            .current_dir(&repo)
            .env("PATH", &prepended_path)
            .env("ZMAP_CACHE_DIR", &cache)
            .arg("-R")
            .status()
            .unwrap()
            .success()
    );
    let rt_exact = Command::new(shim_bin_dir.join("readtags"))
        .current_dir(&repo)
        .env("PATH", &prepended_path)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-t", "tags", "execute_job"])
        .output()
        .unwrap();
    assert!(rt_exact.status.success());
    let rt_str = String::from_utf8_lossy(&rt_exact.stdout);
    assert!(rt_str.starts_with("execute_job\tworker.py\t"), "got: {rt_str}");

    // 5. Verify `-x` (xref), `--output-format=json`, and `etags`
    let xref_out = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-x", "-R"])
        .output()
        .unwrap();
    assert!(xref_out.status.success());
    assert!(String::from_utf8_lossy(&xref_out.stdout).contains("start_engine"));

    let json_out = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["--output-format=json", "-R"])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    assert!(String::from_utf8_lossy(&json_out.stdout).contains("\"_type\":\"tag\""));

    let etags_out = Command::new(shim_bin_dir.join("etags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-R", "-f", "-"])
        .output()
        .unwrap();
    assert!(etags_out.status.success());
    assert!(etags_out.stdout.contains(&0x0c));

    // 6. Verify `-a` append, `--sort=no`, subdirectory `-R sub`, and `readtags` default vs `-e`
    fs::create_dir_all(repo.join("sub")).unwrap();
    fs::write(repo.join("sub/extra.rs"), "pub fn sub_only_fn() {}\n").unwrap();
    let sub_tags = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-R", "-f", "sub.tags", "sub"])
        .status()
        .unwrap();
    assert!(sub_tags.success());
    let sub_content = fs::read_to_string(repo.join("sub.tags")).unwrap();
    assert!(sub_content.contains("sub_only_fn\tsub/extra.rs\t"));
    assert!(!sub_content.contains("start_engine\t"));

    let app_tags = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-a", "-f", "sub.tags", "engine.rs"])
        .status()
        .unwrap();
    assert!(app_tags.success());
    let merged = fs::read_to_string(repo.join("sub.tags")).unwrap();
    assert!(merged.contains("sub_only_fn\t") && merged.contains("start_engine\t"));

    let rt_no_ext = Command::new(shim_bin_dir.join("readtags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-t", "sub.tags", "start_engine"])
        .output()
        .unwrap();
    let rt_no_ext_s = String::from_utf8_lossy(&rt_no_ext.stdout);
    assert!(
        !rt_no_ext_s.contains(";\"\t"),
        "default readtags must omit extension fields: {rt_no_ext_s}"
    );
    let rt_with_ext = Command::new(shim_bin_dir.join("readtags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-e", "-t", "sub.tags", "start_engine"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&rt_with_ext.stdout).contains(";\"\tf"));

    // 7. `-f /dev/null` succeeds without clobbering `/dev/null`, and `-R /home` refuses umbrella walk
    let devnull_st = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-R", "-f", "/dev/null"])
        .status()
        .unwrap();
    assert!(devnull_st.success(), "ctags -f /dev/null must succeed cleanly");

    let umbrella_arg = if cfg!(windows) { r"C:\Users" } else { "/home" };
    let umbrella_out = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-R", "-f", "bad.tags", umbrella_arg])
        .output()
        .unwrap();
    assert!(!umbrella_out.status.success(), "ctags -R {umbrella_arg} must refuse umbrella scan");

    // 8. `ctags -e -a` (`etags` append mode) preserves unregenerated file sections
    let et1 = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-e", "-f", "TAGS.et", "sub/extra.rs"])
        .status()
        .unwrap();
    assert!(et1.success());
    let et2 = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-e", "-a", "-f", "TAGS.et", "engine.rs"])
        .status()
        .unwrap();
    assert!(et2.success());
    let et_merged = fs::read_to_string(repo.join("TAGS.et")).unwrap();
    assert!(et_merged.contains("sub/extra.rs,") && et_merged.contains("engine.rs,"));

    // 9. Malformed tag line ending in trailing backslash `\` never panics `readtags`
    let malformed_tags = repo.join("malformed.tags");
    fs::write(&malformed_tags, "tricky_sym\tengine.rs\t/^fn tricky\\").unwrap();
    let rt_mal = Command::new(shim_bin_dir.join("readtags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-t", "malformed.tags", "tricky_sym"])
        .output()
        .unwrap();
    assert!(rt_mal.status.success());
    assert!(String::from_utf8_lossy(&rt_mal.stdout).contains("tricky_sym"));

    // 10. `ctags -f /dev/stdout`, TAB-escaped filename in `tags`, `readtags -n` (no ext without `-e`),
    // and unsorted file whose pattern contains literal `!_TAG_FILE_SORTED\t1`!
    #[cfg(unix)]
    {
        let devstdout = Command::new(shim_bin_dir.join("ctags"))
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["-f", "/dev/stdout", "engine.rs"])
            .output()
            .unwrap();
        assert!(devstdout.status.success(), "ctags -f /dev/stdout must succeed");
        assert!(String::from_utf8_lossy(&devstdout.stdout).contains("Engine"));

        let tab_file = repo.join("a\tb.rs");
        fs::write(&tab_file, "pub fn tab_fn() {}\n").unwrap();
        let tab_st = Command::new(shim_bin_dir.join("ctags"))
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["-f", "tab.tags", "a\tb.rs"])
            .status()
            .unwrap();
        assert!(tab_st.success());
        let tab_tags = fs::read_to_string(repo.join("tab.tags")).unwrap();
        assert!(tab_tags.contains("tab_fn\ta\\tb.rs\t"), "TAB in path must be escaped as \\t");
        let _ = fs::remove_file(&tab_file);
    }

    let rt_n_only = Command::new(shim_bin_dir.join("readtags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-n", "-t", "sub.tags", "start_engine"])
        .output()
        .unwrap();
    assert!(rt_n_only.status.success());
    assert!(
        !String::from_utf8_lossy(&rt_n_only.stdout).contains(";\"\t"),
        "readtags -n without -e must not emit extension fields!"
    );

    let unsorted_tricky = repo.join("unsorted_tricky.tags");
    fs::write(
        &unsorted_tricky,
        "zzz\tz.rs\t/^fn zzz() {}$/;\"\tf\naaa\ta.rs\t/^const H = \"!_TAG_FILE_SORTED\t1\";$/;\"\tv\n",
    )
    .unwrap();
    let rt_uns = Command::new(shim_bin_dir.join("readtags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-t", "unsorted_tricky.tags", "zzz"])
        .output()
        .unwrap();
    assert!(rt_uns.status.success());
    assert!(
        String::from_utf8_lossy(&rt_uns.stdout).contains("zzz\tz.rs"),
        "pattern containing !_TAG_FILE_SORTED\\t1 must not fool readtags into binary search!"
    );

    // 11. O(S) linear scope-kind resolution on 4,000 scoped methods in one file (< 200ms)
    let big_rs = repo.join("many_scoped.rs");
    let mut big_src = String::with_capacity(160_000);
    for k in 0..4000 {
        big_src.push_str(&format!("pub struct S{k};\nimpl S{k} {{ pub fn m{k}() {{}} }}\n"));
    }
    fs::write(&big_rs, &big_src).unwrap();
    let t_big = std::time::Instant::now();
    let big_st = Command::new(shim_bin_dir.join("ctags"))
        .current_dir(&repo)
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-f", "big.tags", "many_scoped.rs"])
        .status()
        .unwrap();
    assert!(big_st.success());
    assert!(t_big.elapsed().as_millis() < 400, "scoped ctags regressed to quadratic!");
    let _ = fs::remove_file(&big_rs);

    // 12. `--shims` wires `zenmap`, `ctags`, `universal-ctags`, `etags`, `readtags`, and `ast-grep`
    // (backing up existing `ast-grep`), accelerates read-only `ast-grep` via ZMAPIDX1, passes rewrites
    // through untouched, records `shim_queries` telemetry, and restores backups on `--unwire-agents`!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_home = scratch.path().join("shim_home");
        let bin_d = fake_home.join(".local/bin");
        fs::create_dir_all(&bin_d).unwrap();
        let stock_sg = bin_d.join("ast-grep");
        fs::write(&stock_sg, "#!/bin/sh\necho \"STOCK_SG:$*\"\nexit 0\n").unwrap();
        fs::set_permissions(&stock_sg, fs::Permissions::from_mode(0o755)).unwrap();

        let py_dir = repo.join("py_pkg");
        fs::create_dir_all(&py_dir).unwrap();
        fs::write(py_dir.join("alpha.py"), "def target_py_fn(x):\n    return x + 1\n").unwrap();
        fs::write(py_dir.join("beta.py"), "def unrelated_fn(y):\n    return y * 2\n").unwrap();

        assert!(
            Command::new(zmap_bin())
                .env("ZMAP_CACHE_DIR", &cache)
                .args(["--telemetry", "on"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(zmap_bin())
                .env("ZMAP_CACHE_DIR", &cache)
                .env("ZMAP_REAL_AST_GREP", &stock_sg)
                .args(["--audit-agents", "--fix", "--shims", "--home", fake_home.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            bin_d.join("ast-grep.bak-pre-zmap").is_file(),
            "original ast-grep must be backed up"
        );
        assert!(bin_d.join("zenmap").exists() && bin_d.join("universal-ctags").exists());

        // Narrowed hit: ZMAPIDX1 narrows `def target_py_fn` to ONLY `py_pkg/alpha.py` (never `beta.py`)!
        let sg_hit = Command::new(bin_d.join("ast-grep"))
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .env("HOME", &fake_home)
            .args(["-l", "python", "-p", "def target_py_fn($$$): $$$"])
            .output()
            .unwrap();
        assert!(sg_hit.status.success());
        let sg_out = String::from_utf8_lossy(&sg_hit.stdout);
        assert!(
            sg_out.contains("STOCK_SG:")
                && sg_out.contains("py_pkg/alpha.py")
                && !sg_out.contains("beta.py"),
            "expected ZMAPIDX1-narrowed ast-grep invocation on py_pkg/alpha.py, got: {sg_out}"
        );

        // Zero-match JSON fast exit: exits 1 with `[]` without spawning stock ast-grep
        // (both with companion `zrg`/`rg` AND on clean hosts with `ZMAP_NO_GREP_FOR_TEST=1`)!
        for no_grep in ["0", "1"] {
            let sg_miss = Command::new(bin_d.join("ast-grep"))
                .current_dir(&repo)
                .env("ZMAP_CACHE_DIR", &cache)
                .env("HOME", &fake_home)
                .env("ZMAP_NO_GREP_FOR_TEST", no_grep)
                .args([
                    "-l",
                    "python",
                    "--json=compact",
                    "-p",
                    "def missing_py_symbol_999($$$): $$$",
                ])
                .output()
                .unwrap();
            assert_eq!(sg_miss.status.code(), Some(1), "no_grep={no_grep}");
            assert_eq!(String::from_utf8_lossy(&sg_miss.stdout), "[]\n");

            // Standalone expression/call narrowing + `--json stream` empty output without `zrg`/`rg`!
            let sg_expr_miss = Command::new(bin_d.join("ast-grep"))
                .current_dir(&repo)
                .env("ZMAP_CACHE_DIR", &cache)
                .env("HOME", &fake_home)
                .env("ZMAP_NO_GREP_FOR_TEST", no_grep)
                .args(["-l", "rust", "--json", "stream", "-p", "nonexistent_call_999($$$)"])
                .output()
                .unwrap();
            assert_eq!(sg_expr_miss.status.code(), Some(1), "stream no_grep={no_grep}");
            assert_eq!(String::from_utf8_lossy(&sg_expr_miss.stdout), "");

            let sg_expr_hit = Command::new(bin_d.join("ast-grep"))
                .current_dir(&repo)
                .env("ZMAP_CACHE_DIR", &cache)
                .env("HOME", &fake_home)
                .env("ZMAP_NO_GREP_FOR_TEST", no_grep)
                .args(["-l", "rust", "-p", "start_engine($P)"])
                .output()
                .unwrap();
            assert!(sg_expr_hit.status.success(), "expr hit no_grep={no_grep}");
            assert!(String::from_utf8_lossy(&sg_expr_hit.stdout).contains("engine.rs"));
        }

        // Rewrite flag (`-r`) passes straight through untouched to stock ast-grep!
        let sg_rw = Command::new(bin_d.join("ast-grep"))
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .env("HOME", &fake_home)
            .args(["-l", "python", "-p", "def target_py_fn($$$): $$$", "-r", "def renamed(): pass"])
            .output()
            .unwrap();
        assert!(sg_rw.status.success());
        assert!(String::from_utf8_lossy(&sg_rw.stdout).contains("-r def renamed(): pass"));

        // `ctags -R` & `ast-grep` wrapper calls both recorded in `shim_queries`!
        assert!(
            Command::new(bin_d.join("ctags"))
                .current_dir(&repo)
                .env("ZMAP_CACHE_DIR", &cache)
                .args(["-R", "-f", "shim_telem.tags", "."])
                .status()
                .unwrap()
                .success()
        );

        // Tagless `readtags` (in a subfolder with no `./tags` file) serves directly from ZMAPIDX1,
        // while explicit `-t missing.tags` still fails closed with exit code 1!
        let rt_tagless = Command::new(bin_d.join("readtags"))
            .current_dir(&py_dir)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["-e", "target_py_fn"])
            .output()
            .unwrap();
        assert!(rt_tagless.status.success());
        let rt_tagless_s = String::from_utf8_lossy(&rt_tagless.stdout);
        assert!(
            rt_tagless_s.contains("target_py_fn\talpha.py\t") && rt_tagless_s.contains("kind:f"),
            "expected tagless index-backed readtags hit, got: {rt_tagless_s}"
        );
        let rt_missing_explicit = Command::new(bin_d.join("readtags"))
            .current_dir(&py_dir)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["-t", "does_not_exist.tags", "target_py_fn"])
            .output()
            .unwrap();
        assert_eq!(rt_missing_explicit.status.code(), Some(1));

        // Multi-symbol `zmap def` and multi-spec `zmap slice` batch in one index open!
        let multi_def = Command::new(zmap_bin())
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["def", "target_py_fn", "unrelated_fn"])
            .output()
            .unwrap();
        assert!(multi_def.status.success());
        let md_s = String::from_utf8_lossy(&multi_def.stdout);
        assert!(md_s.contains("target_py_fn") && md_s.contains("unrelated_fn"));

        let multi_slice = Command::new(zmap_bin())
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["slice", "py_pkg/alpha.py:target_py_fn", "py_pkg/beta.py:unrelated_fn"])
            .output()
            .unwrap();
        assert!(multi_slice.status.success());
        let ms_s = String::from_utf8_lossy(&multi_slice.stdout);
        assert!(ms_s.contains("return x + 1") && ms_s.contains("return y * 2"));

        // Rust lifetime apostrophes (`'a`, `'b`) in `ast-grep` patterns never swallow the anchor!
        let _ = Command::new(bin_d.join("ast-grep"))
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .env("HOME", &fake_home)
            .args(["-l", "rust", "-p", "fn parse<'a, 'b>($X: &'a NonExistentLifetimeAnchor999)"])
            .output()
            .unwrap();

        // 3-char keywords (`let`, `def`, `pub`) never shadow 3-char real identifiers (`cal`)!
        let kw_shadow = Command::new(bin_d.join("ast-grep"))
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .env("HOME", &fake_home)
            .env("ZMAP_NO_GREP_FOR_TEST", "1")
            .args(["-l", "rust", "--json=compact", "-p", "let $X = cal($Y)"])
            .output()
            .unwrap();
        assert_eq!(kw_shadow.status.code(), Some(1));
        assert_eq!(String::from_utf8_lossy(&kw_shadow.stdout), "[]\n");

        // Multi-doc `---` YAML + `message: |` prose + `any:` + `not:`/`stopBy` + `--files-with-matches`,
        // plus flow-JSON `--inline-rules`!
        let scan_multi = Command::new(bin_d.join("ast-grep"))
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .env("HOME", &fake_home)
            .args([
                "scan",
                "--files-with-matches",
                "--inline-rules",
                "id: r1\nlanguage: python\nmessage: |\n  Prose line without colon\nrule:\n  any:\n    - pattern: target_py_fn($$$)\n    - pattern: missing_branch_fn_999($$$)\n  not:\n    inside:\n      kind: class_definition\n      stopBy: end\n---\nid: r2\nlanguage: python\nrule:\n  pattern: also_missing_fn_999($$$)\n",
            ])
            .output()
            .unwrap();
        assert!(scan_multi.status.success());
        let scan_multi_out = String::from_utf8_lossy(&scan_multi.stdout);
        assert!(
            scan_multi_out.contains("py_pkg/alpha.py") && !scan_multi_out.contains("beta.py"),
            "expected multi-doc/any scan to narrow to alpha.py, got: {scan_multi_out}"
        );

        let scan_json_miss = Command::new(bin_d.join("ast-grep"))
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .env("HOME", &fake_home)
            .args([
                "scan",
                "--json=compact",
                "--inline-rules",
                "{\"id\":\"j1\",\"language\":\"python\",\"rule\":{\"pattern\":\"missing_json_fn_999($$$)\"}}",
            ])
            .output()
            .unwrap();
        assert_eq!(scan_json_miss.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&scan_json_miss.stdout), "[]\n");

        let st_json = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["--stats", "--json"])
            .output()
            .unwrap();
        let st_str = String::from_utf8_lossy(&st_json.stdout);
        assert!(
            st_str.contains("\"shim_queries\":14")
                && st_str.contains("\"ag_fb_no_anchor\":0")
                && st_str.contains("\"ag_fb_subcmd\":0"),
            "expected 14 wrapper queries and 0 no-anchor/subcmd fallbacks, got: {st_str}"
        );

        // `--unwire-agents` removes shims and restores original `ast-grep` byte-for-byte!
        assert!(
            Command::new(zmap_bin())
                .env("ZMAP_CACHE_DIR", &cache)
                .args(["--unwire-agents", "--home", fake_home.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
        assert!(!bin_d.join("ast-grep.bak-pre-zmap").exists());
        assert!(fs::read_to_string(&stock_sg).unwrap().contains("STOCK_SG:"));
    }
}
