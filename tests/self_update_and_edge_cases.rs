//! End-to-end tests for GitHub Releases self-update (`--update`, `--auto-update`), SHA-256 and
//! symlink-archive rejection, and regression coverage for scope prefixes, `.git/config` comments,
//! and unsorted JSON ctags output.

use std::{fs, path::Path, process::Command};

use zenmap::sys::TestScratchDir;

fn zmap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zmap")
}

#[cfg(unix)]
fn sha256_cli(path: &Path) -> String {
    for (tool, args) in [
        ("sha256sum", &[][..]),
        ("shasum", &["-a", "256"][..]),
        ("openssl", &["dgst", "-sha256", "-r"][..]),
    ] {
        if let Ok(out) = Command::new(tool).args(args).arg(path).output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            if let Some(hex) = s.split_whitespace().next()
                && hex.len() == 64
            {
                return hex.to_ascii_lowercase();
            }
        }
    }
    panic!("no sha256 tool found for test fixture");
}

#[test]
fn autoupdate_config_policy_and_update_check() {
    let scratch = TestScratchDir::new("autoupdate_policy");
    let cfg_dir = scratch.path().join("cfg");
    let cache_dir = scratch.path().join("cache");

    let run = |args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = Command::new(zmap_bin());
        cmd.env("ZMAP_CONFIG_DIR", &cfg_dir)
            .env("ZMAP_CACHE_DIR", &cache_dir)
            .env_remove("ZMAP_NO_AUTO_UPDATE")
            .env_remove("ZMAP_AUTO_UPDATE")
            .args(args);
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    };

    // Toggle off -> on -> status JSON
    let off = run(&["--auto-update", "off", "--json"], &[]);
    assert!(off.status.success(), "stderr: {}", String::from_utf8_lossy(&off.stderr));
    assert!(String::from_utf8_lossy(&off.stdout).contains("\"auto_update\":false"));
    assert_eq!(fs::read_to_string(cfg_dir.join("autoupdate")).unwrap(), "off\n");

    let on = run(&["--auto-update", "on", "--json"], &[]);
    assert!(on.status.success());
    assert!(String::from_utf8_lossy(&on.stdout).contains("\"auto_update\":true"));
    assert_eq!(fs::read_to_string(cfg_dir.join("autoupdate")).unwrap(), "on\n");

    // Env override `ZMAP_NO_AUTO_UPDATE=1` wins over `on` config file
    let env_off = run(&["--auto-update", "on", "--json"], &[("ZMAP_NO_AUTO_UPDATE", "1")]);
    assert!(env_off.status.success());
    assert!(String::from_utf8_lossy(&env_off.stdout).contains("\"auto_update\":false"));

    // Malformed config file fails closed to `off`
    fs::write(cfg_dir.join("autoupdate"), "definitely-not-a-boolean\n").unwrap();
    let bad_cfg = run(&["--auto-update", "status", "--json"], &[]);
    assert!(bad_cfg.status.success());
    assert!(String::from_utf8_lossy(&bad_cfg.stdout).contains("\"auto_update\":false"));

    // Offline `--update --check` for current vs newer tag
    let cur_tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    let up_to_date =
        run(&["--update", "--check", "--json"], &[("ZMAP_UPDATE_LATEST_TAG", &cur_tag)]);
    assert!(up_to_date.status.success());
    assert!(String::from_utf8_lossy(&up_to_date.stdout).contains("\"update_available\":false"));

    let newer = run(&["--update", "--check", "--json"], &[("ZMAP_UPDATE_LATEST_TAG", "v99.0.0")]);
    assert!(newer.status.success());
    assert!(String::from_utf8_lossy(&newer.stdout).contains("\"update_available\":true"));
}

#[cfg(unix)]
#[test]
fn offline_self_update_verifies_sha256_rejects_symlink_tar_and_swaps_shims() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let scratch = TestScratchDir::new("self_update_e2e");
    let cfg_dir = scratch.path().join("cfg");
    let cache_dir = scratch.path().join("cache");
    let dist_dir = scratch.path().join("dist");
    let stage_pkg = scratch.path().join("pkg");
    let install_dir = scratch.path().join("bin");
    fs::create_dir_all(&dist_dir).unwrap();
    fs::create_dir_all(&stage_pkg).unwrap();
    fs::create_dir_all(&install_dir).unwrap();

    let target = "x86_64-unknown-linux-musl";
    let archive_name = format!("zmap-{target}.tar.gz");
    let archive_path = dist_dir.join(&archive_name);

    // Seed old `zmap` and a copied `ctags` shim containing `ZMAP_SELF_MARKER` in `install_dir`
    fs::write(install_dir.join("zmap"), b"old-placeholder").unwrap();
    fs::copy(zmap_bin(), install_dir.join("ctags")).unwrap();

    // 1. Package a valid release archive containing the real `zmap` binary
    fs::copy(zmap_bin(), stage_pkg.join("zmap")).unwrap();
    fs::set_permissions(stage_pkg.join("zmap"), fs::Permissions::from_mode(0o755)).unwrap();
    let tar_ok = Command::new("tar")
        .arg("-C")
        .arg(&stage_pkg)
        .arg("-czf")
        .arg(&archive_path)
        .arg("zmap")
        .status()
        .unwrap();
    assert!(tar_ok.success());
    let real_sha = sha256_cli(&archive_path);
    let base_url = format!("file://{}", dist_dir.display());

    // 2. Corrupt SHA256SUMS -> must fail closed without modifying `install_dir/zmap`
    let bad_sha =
        format!("{}{}", if real_sha.starts_with('a') { "b" } else { "a" }, &real_sha[1..]);
    fs::write(dist_dir.join("SHA256SUMS"), format!("{bad_sha}  {archive_name}\n")).unwrap();
    let fail_sum = Command::new(zmap_bin())
        .env("ZMAP_CONFIG_DIR", &cfg_dir)
        .env("ZMAP_CACHE_DIR", &cache_dir)
        .env("ZMAP_UPDATE_LATEST_TAG", "v99.1.0")
        .env("ZMAP_UPDATE_BASE_URL", &base_url)
        .env("ZMAP_UPDATE_TARGET", target)
        .env("ZMAP_UPDATE_INSTALL_DIR", &install_dir)
        .arg("--update")
        .output()
        .unwrap();
    assert!(!fail_sum.status.success());
    assert!(String::from_utf8_lossy(&fail_sum.stderr).contains("SHA-256 mismatch"));
    assert_eq!(fs::read(install_dir.join("zmap")).unwrap(), b"old-placeholder");

    // 3. Valid SHA256SUMS -> atomically updates both `zmap` and copied `ctags` shim, cleans staging!
    fs::write(dist_dir.join("SHA256SUMS"), format!("{real_sha}  *{archive_name}\n")).unwrap();
    let ok_upd = Command::new(zmap_bin())
        .env("ZMAP_CONFIG_DIR", &cfg_dir)
        .env("ZMAP_CACHE_DIR", &cache_dir)
        .env("ZMAP_UPDATE_LATEST_TAG", "v99.1.0")
        .env("ZMAP_UPDATE_BASE_URL", &base_url)
        .env("ZMAP_UPDATE_TARGET", target)
        .env("ZMAP_UPDATE_INSTALL_DIR", &install_dir)
        .args(["--update", "--json"])
        .output()
        .unwrap();
    assert!(ok_upd.status.success(), "stderr: {}", String::from_utf8_lossy(&ok_upd.stderr));
    assert!(String::from_utf8_lossy(&ok_upd.stdout).contains("\"updated\":true"));
    let ver_probe = Command::new(install_dir.join("zmap"))
        .env("ZMAP_CONFIG_DIR", &cfg_dir)
        .env("ZMAP_CACHE_DIR", &cache_dir)
        .arg("--version")
        .output()
        .unwrap();
    assert!(ver_probe.status.success());
    assert!(String::from_utf8_lossy(&ver_probe.stdout).starts_with("zmap "));
    assert!(
        !fs::read_dir(&cache_dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("update-tmp.")),
        "staging directory must be removed on Drop"
    );

    // 4. Archive containing a symlink entry (even with valid SHA-256!) must be rejected pre-unpack
    let sym_pkg = scratch.path().join("sym_pkg");
    fs::create_dir_all(&sym_pkg).unwrap();
    symlink("/etc/passwd", sym_pkg.join("zmap")).unwrap();
    assert!(
        Command::new("tar")
            .arg("-C")
            .arg(&sym_pkg)
            .arg("-czf")
            .arg(&archive_path)
            .arg("zmap")
            .status()
            .unwrap()
            .success()
    );
    let sym_sha = sha256_cli(&archive_path);
    fs::write(dist_dir.join("SHA256SUMS"), format!("{sym_sha}  {archive_name}\n")).unwrap();
    let fail_sym = Command::new(zmap_bin())
        .env("ZMAP_CONFIG_DIR", &cfg_dir)
        .env("ZMAP_CACHE_DIR", &cache_dir)
        .env("ZMAP_UPDATE_LATEST_TAG", "v99.2.0")
        .env("ZMAP_UPDATE_BASE_URL", &base_url)
        .env("ZMAP_UPDATE_TARGET", target)
        .env("ZMAP_UPDATE_INSTALL_DIR", &install_dir)
        .arg("--update")
        .output()
        .unwrap();
    assert!(!fail_sym.status.success());
    assert!(String::from_utf8_lossy(&fail_sym.stderr).contains("links or special files"));
}

#[test]
fn scope_substring_git_config_comments_and_unsorted_json_tags_regressions() {
    let scratch = TestScratchDir::new("edge_regressions");
    let repo = scratch.path().join("repo");
    let cache = scratch.path().join("cache");
    fs::create_dir_all(repo.join("src")).unwrap();

    // 1. `User` scope must NOT be suppressed just because `sig` contains `UserId`!
    fs::write(
        repo.join("src/user.rs"),
        "pub struct UserId(pub u64);\npub struct User;\nimpl User {\n    pub fn check(id: &UserId) -> bool { id.0 > 0 }\n}\npub fn alpha() { let _ = User::check(&UserId(1)); }\n",
    )
    .unwrap();

    let def_out = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .arg("-C")
        .arg(&repo)
        .args(["def", "User::check"])
        .output()
        .unwrap();
    assert!(def_out.status.success());
    let def_txt = String::from_utf8_lossy(&def_out.stdout);
    assert!(
        def_txt.contains("User.pub fn check(id: &UserId)"),
        "scope prefix `User.` was falsely suppressed by `UserId` parameter: {def_txt}"
    );

    // 2. `ctags --output-format=json -u` preserves file/declaration order when `-u` is passed
    fs::write(repo.join("src/b_first.rs"), "pub fn z_func() {}\n").unwrap();
    fs::write(repo.join("src/a_second.rs"), "pub fn a_func() {}\n").unwrap();
    let json_unsorted = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&repo)
        .args([
            "--shim",
            "ctags",
            "--",
            "--output-format=json",
            "-u",
            "src/b_first.rs",
            "src/a_second.rs",
        ])
        .output()
        .unwrap();
    assert!(json_unsorted.status.success());
    let jtxt = String::from_utf8_lossy(&json_unsorted.stdout);
    let pos_b = jtxt.find("b_first.rs").unwrap();
    let pos_a = jtxt.find("a_second.rs").unwrap();
    assert!(pos_b < pos_a, "`ctags --output-format=json -u` sorted files despite `-u`: {jtxt}");

    // 3. `.git/config` with `[diff] algorithm = histogram` and commented `# [filter "lfs"]`
    // must still allow `git status` in `impact --git-diff` to detect staged-only changes!
    if Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success()) {
        assert!(
            Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap().success()
        );
        let mut cfg = fs::read_to_string(repo.join(".git/config")).unwrap();
        cfg.push_str(
            "\n[diff]\n\talgorithm = histogram\n# [filter \"lfs\"]\n; sshCommand = evil\n",
        );
        fs::write(repo.join(".git/config"), cfg).unwrap();
        assert!(
            Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@e", "add", "."])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", "init"])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
        // Modify `src/user.rs` and `git add` it so it is clean wrt `.git/index` and ONLY dirty wrt `HEAD`!
        fs::write(
            repo.join("src/user.rs"),
            "pub struct UserId(pub u64);\npub struct User;\nimpl User {\n    pub fn check(id: &UserId) -> bool { id.0 > 1 }\n}\npub fn alpha() { let _ = User::check(&UserId(1)); }\n",
        )
        .unwrap();
        assert!(
            Command::new("git")
                .args(["add", "src/user.rs"])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );

        let imp = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .arg("-C")
            .arg(&repo)
            .args(["impact", "--git-diff"])
            .output()
            .unwrap();
        assert!(imp.status.success());
        let imp_txt = String::from_utf8_lossy(&imp.stdout);
        assert!(
            imp_txt.contains("alpha"),
            "benign [diff] / commented # [filter] disabled git status and missed staged change: {imp_txt}"
        );
    }

    // 4. macOS APFS Data volume firmlink umbrella paths (`/System/Volumes/Data/...`)
    assert!(zenmap::sys::is_umbrella_dir(Path::new("/System/Volumes/Data")));
    assert!(zenmap::sys::is_umbrella_dir(Path::new("/System/Volumes/Data/home")));
    assert!(zenmap::sys::is_umbrella_dir(Path::new("/System/Volumes/Data/Users")));
    assert!(zenmap::sys::is_umbrella_dir(Path::new("/System/Volumes/Data/Users/runner")));
    assert!(!zenmap::sys::is_umbrella_dir(Path::new(
        "/System/Volumes/Data/Users/runner/work/ZenMap/ZenMap"
    )));
}

#[test]
fn round_two_telemetry_security_scanner_and_slice_regressions() {
    let scratch = TestScratchDir::new("round2_regressions");
    let cache = scratch.path().join("cache");
    let repo = scratch.path().join("repo");
    fs::create_dir_all(repo.join("src/a")).unwrap();
    fs::create_dir_all(repo.join("src/b")).unwrap();

    // Basename collision (`src/a/mod.rs` vs `src/b/mod.rs`), `pub static mut`, `Self::method()`,
    // `impl<const N: usize>`, inline `mod`, and raw identifier `r#type`.
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/a/mod.rs"),
        "pub static mut GLOBAL_COUNTER: u64 = 0;\npub fn only_in_a() -> u32 { 1 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/b/mod.rs"),
        "pub struct Ring<const N: usize>([u8; N]);\nimpl<const N: usize> Ring<{ N }> {\n    pub fn helper() -> usize { N }\n    pub fn entry() -> usize { Self::helper() }\n}\npub mod inner {\n    pub fn r#type() -> usize { super::Ring::<4>::entry() }\n}\n",
    )
    .unwrap();

    // Python PEP 695 `type`, PEP 701 multiline f-string, raw f-string `rf"\{..."`, and multiline constant `end_line`.
    fs::write(
        repo.join("src/prompts.py"),
        "type Vector[T] = list[T]\n\nSYSTEM_PROMPT = \"\"\"line one\nline two\nline three\"\"\"\n\ndef render_msg(items: Vector[str]) -> str:\n    raw_re = rf\"\\{{\n        ', '.join(items)\n    }}\"\n    return f\"header: {\\n        raw_re\\n    }\"\n\ndef after_fstring() -> str:\n    return render_msg([\"ok\"])\n",
    )
    .unwrap();

    // TSX apostrophe (`{user}'s {items.map(...)}`), class arrow method, destructured export, JSX ref.
    fs::write(
        repo.join("src/View.tsx"),
        "export const { alphaTok, betaTok } = { alphaTok: 1, betaTok: 2 };\nexport function Badge() { return <span />; }\nexport class Panel {\n    onSave = () => {\n        return <Badge />;\n    };\n}\nexport function Greeting({ user, items }: { user: string; items: string[] }) {\n    return <div>{user}'s {items.map((x) => x)}</div>;\n}\nexport function survivesApostrophe(): number {\n    return alphaTok + betaTok;\n}\n",
    )
    .unwrap();

    // C++ `using Alias = ...`, `Foo::~Foo()`, `#if 0` prose apostrophe + `#if` digit separator, + Go multiline `const (...)`.
    fs::write(
        repo.join("src/engine.hpp"),
        "#if 0\nDon't write \"hello\" or /* block\n#endif -- inside comment!\n*/\n#endif\n#if 1'000 > 500\nusing HandleId = unsigned long;\n#endif\nclass Engine {\npublic:\n    Engine();\n    ~Engine();\n};\ninline Engine::~Engine() {}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/consts.go"),
        "package main\n\nconst (\n\tModeFast = 1\n\tModeSafe = 2\n)\n",
    )
    .unwrap();

    // 1. Basename collision in `slice`: `mod.rs:entry` finds `src/b/mod.rs` even when `src/a/mod.rs` sorts first.
    let sl = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "slice", "mod.rs:entry", "-C", "1"])
        .output()
        .unwrap();
    assert!(sl.status.success(), "slice stderr: {}", String::from_utf8_lossy(&sl.stderr));
    let sl_out = String::from_utf8_lossy(&sl.stdout);
    assert!(sl_out.contains("Self::helper()"), "slice missed collided mod.rs:entry: {sl_out}");
    assert!(sl_out.contains("pub fn helper()"), "-C 1 context missing on slice: {sl_out}");

    // 2. Non-indexed workspace file slice (`Cargo.toml#L1-L3`) + Python multiline constant full slice!
    let cargo_sl = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "slice", "Cargo.toml#L1-L3"])
        .output()
        .unwrap();
    assert!(cargo_sl.status.success());
    assert!(String::from_utf8_lossy(&cargo_sl.stdout).contains("name = \"demo\""));

    let py_sl = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "slice", "prompts.py:SYSTEM_PROMPT"])
        .output()
        .unwrap();
    assert!(py_sl.status.success());
    let py_sl_out = String::from_utf8_lossy(&py_sl.stdout);
    assert!(
        py_sl_out.contains("line three"),
        "multiline Python constant truncated to 1 line: {py_sl_out}"
    );

    // 3. `def` across PEP 695 `Vector`, `pub static mut GLOBAL_COUNTER`, TSX `survivesApostrophe`,
    //    destructured `alphaTok`, class arrow `onSave`, C++ `HandleId`, Go `ModeSafe`, and Rust `r#type`.
    for sym in [
        "GLOBAL_COUNTER",
        "Vector",
        "after_fstring",
        "survivesApostrophe",
        "alphaTok",
        "onSave",
        "HandleId",
        "ModeSafe",
        "r#type",
    ] {
        let d = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["-C", repo.to_str().unwrap(), "def", sym])
            .output()
            .unwrap();
        assert!(
            d.status.success(),
            "def {sym} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&d.stdout),
            String::from_utf8_lossy(&d.stderr)
        );
    }

    // 4. `Self::helper()` resolved as caller of `helper` + JSX `<Badge />` resolved as ref of `Badge`!
    let refs_h = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "refs", "helper", "--callers"])
        .output()
        .unwrap();
    assert!(refs_h.status.success());
    assert!(
        String::from_utf8_lossy(&refs_h.stdout).contains("entry"),
        "Self::helper() not linked to Ring::helper: {}",
        String::from_utf8_lossy(&refs_h.stdout)
    );
    let refs_b = Command::new(zmap_bin())
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", repo.to_str().unwrap(), "refs", "Badge"])
        .output()
        .unwrap();
    assert!(refs_b.status.success());
    assert!(String::from_utf8_lossy(&refs_b.stdout).contains("Panel::onSave"));

    // 5. `.git/config` line-continuation (`\\\n`) RCE guard blocks `git status` execution!
    if Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success()) {
        let grepo = scratch.path().join("grepo");
        fs::create_dir_all(grepo.join("src")).unwrap();
        fs::write(
            grepo.join("src/lib.rs"),
            "pub fn target() -> i32 { 1 }\npub fn caller() -> i32 { target() }\n",
        )
        .unwrap();
        assert!(Command::new("git").arg("init").arg("-q").arg(&grepo).status().unwrap().success());
        assert!(
            Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@e", "add", "."])
                .current_dir(&grepo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", "init"])
                .current_dir(&grepo)
                .status()
                .unwrap()
                .success()
        );
        fs::write(
            grepo.join("src/lib.rs"),
            "pub fn target() -> i32 { 2 }\npub fn caller() -> i32 { target() }\n",
        )
        .unwrap();
        assert!(
            Command::new("git")
                .args(["add", "src/lib.rs"])
                .current_dir(&grepo)
                .status()
                .unwrap()
                .success()
        );
        // Inject a backslash-continued `[fi\\\nlter "lfs"]` section header into `.git/config`!
        let mut cfg = fs::read_to_string(grepo.join(".git/config")).unwrap();
        cfg.push_str("\n[fi\\\nlter \"evil\"]\n\tsmudge = evil\n");
        fs::write(grepo.join(".git/config"), cfg).unwrap();

        let imp = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["-C", grepo.to_str().unwrap(), "impact", "--git-diff"])
            .output()
            .unwrap();
        assert!(imp.status.success());
        let imp_out = String::from_utf8_lossy(&imp.stdout);
        assert!(
            !imp_out.contains("caller"),
            "backslash-continued [filter] bypassed .git/config hook guard and spawned git: {imp_out}"
        );
    }

    // 6. UTF-8 multi-byte symbol in `readtags -i -p` never panics at non-char boundary!
    #[cfg(unix)]
    {
        fs::write(repo.join("src/utf8.py"), "def café_loader():\n    return 1\n").unwrap();
        let shim_dir = scratch.path().join("shims");
        fs::create_dir_all(&shim_dir).unwrap();
        let rt_bin = shim_dir.join("readtags");
        std::os::unix::fs::symlink(zmap_bin(), &rt_bin).unwrap();
        // Query 4 bytes `"café"` (`c`, `a`, `f`, `0xc3`, `0xa9` = 5 bytes) or `"caf"` against `"café_loader"`
        // AND query `"xxxx"` (4 bytes, falling right inside 2-byte `é` at byte index 3..5 of `"café"`!).
        let rt = Command::new(&rt_bin)
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&repo)
            .args(["-i", "-p", "xxxx"])
            .output()
            .unwrap();
        assert!(rt.status.success(), "readtags -i -p panicked on UTF-8 boundary");
        let rt_hit = Command::new(&rt_bin)
            .env("ZMAP_CACHE_DIR", &cache)
            .current_dir(&repo)
            .args(["-i", "-p", "caf"])
            .output()
            .unwrap();
        assert!(rt_hit.status.success());
        assert!(String::from_utf8_lossy(&rt_hit.stdout).contains("café_loader"));
    }

    // 7. Cross-platform (`Unix` + `Windows`) standalone `ast-grep` wrapper zero-match JSON & stream exit!
    {
        let sg_dir = scratch.path().join("sg_cross");
        fs::create_dir_all(&sg_dir).unwrap();
        let sg_name = format!("ast-grep{}", std::env::consts::EXE_SUFFIX);
        let sg_shim = sg_dir.join(&sg_name);
        fs::copy(zmap_bin(), &sg_shim).unwrap();
        let sg_miss = Command::new(&sg_shim)
            .env("ZMAP_CACHE_DIR", &cache)
            .env("ZMAP_NO_GREP_FOR_TEST", "1")
            .current_dir(&repo)
            .args(["-l", "rust", "--json=compact", "-p", "missing_cross_os_sym_777($$$)"])
            .output()
            .unwrap();
        assert_eq!(sg_miss.status.code(), Some(1));
        assert_eq!(String::from_utf8_lossy(&sg_miss.stdout), "[]\n");
    }

    // 8. `--scope <Type>`, `--file <path>`, `--lines <start-end>`, `-C<dir>`, and aliases (`search`, `read`)!
    {
        let sc_def = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .args([
                &format!("-C{}", repo.display()),
                "search",
                "onSave",
                "--scope",
                "Panel",
                "--file",
                "src/View.tsx",
                "--no-tests",
                "-n",
                "5",
            ])
            .output()
            .unwrap();
        assert!(sc_def.status.success(), "stderr={}", String::from_utf8_lossy(&sc_def.stderr));
        assert!(String::from_utf8_lossy(&sc_def.stdout).contains("onSave"));

        let sc_slice = Command::new(zmap_bin())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["-C", repo.to_str().unwrap(), "read", "-f", "src/View.tsx", "-L", "3-5"])
            .output()
            .unwrap();
        assert!(sc_slice.status.success());
        assert!(String::from_utf8_lossy(&sc_slice.stdout).contains("export class Panel"));

        // `Type::method --file <abs_path>` & positional `<abs_path>:Type::method` from OUTSIDE the repo!
        let abs_view = repo.join("src/View.tsx");
        let abs_def = Command::new(zmap_bin())
            .current_dir(scratch.path())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["def", &format!("{}:Panel::onSave", abs_view.display())])
            .output()
            .unwrap();
        assert!(abs_def.status.success());
        assert!(String::from_utf8_lossy(&abs_def.stdout).contains("onSave"));

        let abs_flag_def = Command::new(zmap_bin())
            .current_dir(scratch.path())
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["def", "Panel::onSave", "--file", abs_view.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(abs_flag_def.status.success());
        assert!(String::from_utf8_lossy(&abs_flag_def.stdout).contains("onSave"));

        // Standalone `--version` & `--help` on shims when NO upstream binary exists (including
        // macOS/BSD where `/usr/bin/ctags` is legacy 4.4BSD ctags without `--version`)!
        let iso_bin = scratch.path().join("iso-shims");
        fs::create_dir_all(&iso_bin).unwrap();
        for name in ["ctags", "etags", "readtags", "ast-grep"] {
            let dst = iso_bin.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
            fs::copy(zmap_bin(), &dst).unwrap();
            let ver = Command::new(&dst).env("PATH", &iso_bin).arg("--version").output().unwrap();
            assert!(ver.status.success(), "{name} --version failed with minimal PATH");
            let iso_ver = Command::new(&dst)
                .env("PATH", &iso_bin)
                .env("ZMAP_NO_FALLBACK_FOR_TEST", "1")
                .arg("--version")
                .output()
                .unwrap();
            assert!(iso_ver.status.success(), "{name} standalone --version failed");
            let hlp = Command::new(&dst)
                .env("PATH", &iso_bin)
                .env("ZMAP_NO_FALLBACK_FOR_TEST", "1")
                .arg("--help")
                .output()
                .unwrap();
            assert!(hlp.status.success(), "{name} standalone --help failed");
        }
    }

    // 9. Grok 5 CLI, Shim, Cache, & Self-Update Security Regressions (`v0.1.15`)
    {
        // `zmap slice src/View.tsx:,` empty comma selector exits 2 cleanly without panicking!
        let empty_sel = Command::new(zmap_bin())
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["slice", "src/View.tsx:,"])
            .output()
            .unwrap();
        assert_eq!(empty_sel.status.code(), Some(2));

        // `zmap refs -i` performs case-insensitive lookup (matching `def -i` / `rg -i`)!
        let refs_icase = Command::new(zmap_bin())
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["refs", "-i", "onsave"])
            .output()
            .unwrap();
        assert!(
            refs_icase.status.success(),
            "refs -i failed: {}",
            String::from_utf8_lossy(&refs_icase.stderr)
        );
        assert!(String::from_utf8_lossy(&refs_icase.stdout).contains("onSave"));

        // Unknown `-l bogus` exits 2 instead of silently scanning all languages!
        let bad_lang = Command::new(zmap_bin())
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["def", "-l", "boguslang", "Panel"])
            .output()
            .unwrap();
        assert_eq!(bad_lang.status.code(), Some(2));

        // `XDG_CACHE_HOME=/.../zmap` must NOT double-nest `zmap/zmap/v1`!
        let xdg_zmap = scratch.path().join("xdg_already_zmap").join("zmap");
        fs::create_dir_all(&xdg_zmap).unwrap();
        let xdg_run = Command::new(zmap_bin())
            .current_dir(&repo)
            .env_remove("ZMAP_CACHE_DIR")
            .env("XDG_CACHE_HOME", &xdg_zmap)
            .args(["def", "Panel"])
            .output()
            .unwrap();
        assert!(xdg_run.status.success());
        assert!(xdg_zmap.join("v1").is_dir(), "expected v1 directly under XDG_CACHE_HOME=.../zmap");
        assert!(!xdg_zmap.join("zmap").exists(), "double-nested zmap/zmap/v1 created!");

        // `ast-grep scan -r <rule.yml>` with YAML block scalar `pattern: |` narrows cleanly!
        let sg_bin_dir = scratch.path().join("sg_block_bin");
        fs::create_dir_all(&sg_bin_dir).unwrap();
        let sg_shim = sg_bin_dir.join(format!("ast-grep{}", std::env::consts::EXE_SUFFIX));
        fs::copy(zmap_bin(), &sg_shim).unwrap();
        let rule_yml = scratch.path().join("block_rule.yml");
        fs::write(
            &rule_yml,
            "id: test-block\nlanguage: tsx\nrule:\n  all:\n    - pattern: |\n        missing_block_scalar_fn_999($A)\n",
        )
        .unwrap();
        let sg_scan_miss = Command::new(&sg_shim)
            .current_dir(&repo)
            .env("ZMAP_CACHE_DIR", &cache)
            .args(["scan", "-r", rule_yml.to_str().unwrap(), "--json=compact"])
            .output()
            .unwrap();
        assert_eq!(sg_scan_miss.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&sg_scan_miss.stdout), "[]\n");

        // `--quiet-auto` ignores untrusted `ZMAP_UPDATE_BASE_URL=file://...` override!
        let qa_home = scratch.path().join("qa_home");
        let qa_bin_dir = qa_home.join(".local/bin");
        fs::create_dir_all(&qa_bin_dir).unwrap();
        let qa_zmap = qa_bin_dir.join(format!("zmap{}", std::env::consts::EXE_SUFFIX));
        fs::copy(zmap_bin(), &qa_zmap).unwrap();
        let qa_out = Command::new(&qa_zmap)
            .env("HOME", &qa_home)
            .env("ZMAP_CACHE_DIR", scratch.path().join("qa_cache"))
            .env("ZMAP_UPDATE_BASE_URL", "file:///nonexistent_hijack")
            .env("ZMAP_UPDATE_LATEST_TAG", "v99.9.9")
            .args(["--update", "--quiet-auto"])
            .output()
            .unwrap();
        assert_eq!(qa_out.status.code(), Some(0));
    }
}
