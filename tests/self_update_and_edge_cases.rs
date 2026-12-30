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
    let ver_probe = Command::new(install_dir.join("zmap")).arg("--version").output().unwrap();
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
