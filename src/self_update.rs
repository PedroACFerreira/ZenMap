//! Zero-dependency GitHub Releases self-update and 24h background auto-update (on by default).
//!
//! System `curl` / `tar` (or PowerShell) only move bytes. This module verifies the full 256-bit
//! SHA-256 digest against the release's `SHA256SUMS` in pure Rust, refuses links and unsafe paths
//! before unpacking, proves the new binary runs on this CPU/OS, and atomically swaps it into place.
//! Staging always lives inside the private `0700` cache directory (`~/.cache/zmap/v1`), never `/tmp`.

use std::{
    env,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use crate::{
    auth::sha256_file_hex,
    sys::{
        self, atomic_write_private, cache_root_dir, create_private_dir_all, is_safe_cache_path,
        modified_within, read_source_bounded, user_home_dir,
    },
};

const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const STAMP: &str = "autoupdate.stamp";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);
pub(crate) const STALE_AFTER: Duration = Duration::from_secs(600);
const EXE: &str = env::consts::EXE_SUFFIX;
const CURL: &str = if cfg!(windows) { "curl.exe" } else { "curl" };

/// Published builds in `.github/workflows/release.yml` (`-gnu` precedes `-musl` so static musl acts
/// as automatic fallback if the host's `glibc` is older than the runner's).
const RELEASE_TARGETS: &str = "\
    x86_64-unknown-linux-gnu x86_64-unknown-linux-musl \
    aarch64-unknown-linux-gnu aarch64-unknown-linux-musl \
    aarch64-apple-darwin x86_64-apple-darwin \
    x86_64-pc-windows-msvc aarch64-pc-windows-msvc";

fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" | "enable" | "enabled" => Some(true),
        "0" | "false" | "off" | "no" | "disable" | "disabled" => Some(false),
        _ => None,
    }
}

fn env_bool(key: &str) -> Option<bool> {
    parse_bool(&env::var_os(key)?.to_string_lossy())
}

fn github_repo_url(allow_override: bool) -> Result<String, String> {
    if !allow_override {
        return Ok(REPO_URL.to_owned());
    }
    let Some(raw) = env::var("ZMAP_GITHUB_REPO").ok().filter(|s| !s.trim().is_empty()) else {
        return Ok(REPO_URL.to_owned());
    };
    let slug = raw.trim().trim_matches('/');
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    let Some((owner, repo)) = slug.split_once('/') else {
        return Err("ZMAP_GITHUB_REPO must be formatted as owner/repo".into());
    };
    if !valid_part(owner) || !valid_part(repo) || repo.contains('/') {
        return Err("ZMAP_GITHUB_REPO contains invalid characters".into());
    }
    Ok(format!("https://github.com/{owner}/{repo}"))
}

fn zmap_config_dir() -> Option<PathBuf> {
    if let Some(dir) = env_path("ZMAP_CONFIG_DIR").filter(|p| is_safe_cache_path(p)) {
        return Some(dir);
    }
    #[cfg(windows)]
    if let Some(appdata) = env_path("APPDATA").filter(|p| p.is_absolute()) {
        return Some(appdata.join("zmap"));
    }
    let xdg = env_path("XDG_CONFIG_HOME").filter(|p| p.is_absolute());
    Some(xdg.or_else(|| Some(user_home_dir()?.join(".config")))?.join("zmap"))
}

pub(crate) fn autoupdate_config_path() -> Option<PathBuf> {
    Some(zmap_config_dir()?.join("autoupdate"))
}

/// Returns `(enabled, source_reason)`. Missing config file means `on` (default); malformed/unreadable
/// config file fails closed to `off` so a hand-edited opt-out attempt never silently updates.
pub(crate) fn autoupdate_policy() -> (bool, &'static str) {
    if env_bool("ZMAP_NO_AUTO_UPDATE") == Some(true) {
        return (false, "ZMAP_NO_AUTO_UPDATE");
    }
    if let Some(on) = env_bool("ZMAP_AUTO_UPDATE") {
        return (on, "ZMAP_AUTO_UPDATE");
    }
    let Some(cfg) = autoupdate_config_path() else { return (false, "no config directory") };
    match read_source_bounded(&cfg, 256) {
        Ok(raw) => parse_bool(&String::from_utf8_lossy(&raw))
            .map_or((false, "unrecognized config file"), |on| (on, "config file")),
        Err(e) if e.kind() == ErrorKind::NotFound => (true, "default"),
        Err(_) => (false, "unreadable config file"),
    }
}

pub(crate) fn is_autoupdate_enabled() -> bool {
    autoupdate_policy().0
}

fn lower_slash_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").to_ascii_lowercase()
}

pub(crate) fn is_package_managed_binary(exe: &Path) -> bool {
    const PREFIXES: &str = "/nix/store/ /opt/homebrew/ /usr/bin/ /bin/ /sbin/ /usr/sbin/";
    const PARTS: &str = "/cellar/ /.cargo/bin/ /cargo/bin/ /scoop/apps/ /scoop/shims/ /chocolatey/ \
        /microsoft/winget/";
    let canon = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let s = lower_slash_path(&canon);
    PREFIXES.split_ascii_whitespace().any(|p| s.starts_with(p))
        || PARTS.split_ascii_whitespace().any(|p| s.contains(p))
        || canon
            .parent()
            .and_then(Path::parent)
            .and_then(|root| read_source_bounded(&root.join(".crates.toml"), 262_144).ok())
            .is_some_and(|raw| String::from_utf8_lossy(&raw).contains("zenmap "))
}

fn is_build_artifact(exe: &Path) -> bool {
    lower_slash_path(exe)
        .split_once("/target/")
        .is_some_and(|(_, r)| r.contains("debug/") || r.contains("release/"))
        || exe.parent().is_some_and(|p| p.join("deps").is_dir() && p.join(".fingerprint").is_dir())
}

pub(crate) fn doctor_autoupdate_summary(exe: &Path) -> (bool, String) {
    if is_package_managed_binary(exe) {
        return (false, "off (installed by a package manager; update through it)".into());
    }
    if is_build_artifact(exe) {
        return (false, "off (local build output)".into());
    }
    let (on, why) = autoupdate_policy();
    let msg = if on {
        format!("on ({why}; checks GitHub Releases every 24h, `zmap --auto-update off` to stop)")
    } else {
        format!("off ({why}; `zmap --auto-update on` to enable)")
    };
    (on, msg)
}

pub(crate) fn run_autoupdate_cli(mode: &str, json: bool) -> Result<String, (i32, String)> {
    let cfg = autoupdate_config_path()
        .ok_or_else(|| (1, "cannot resolve a config directory (is HOME set?)".to_string()))?;
    let shown = cfg.display().to_string();
    let on = match mode {
        "on" => true,
        "off" => false,
        "status" => {
            let exe = env::current_exe().and_then(fs::canonicalize).unwrap_or_default();
            let (eff, state) = doctor_autoupdate_summary(&exe);
            return Ok(if json {
                format!(
                    "{{\"auto_update\":{eff},\"status\":\"{}\",\"config_path\":\"{}\"}}\n",
                    sys::json_escape(&state),
                    sys::json_escape(&shown)
                )
            } else {
                format!("zmap auto-update: {state}\n  config file: {shown}\n")
            });
        }
        _ => return Err((2, "usage: zmap --auto-update [on | off | status]".into())),
    };
    cfg.parent()
        .map_or(Ok(()), create_private_dir_all)
        .and_then(|()| {
            atomic_write_private(&cfg, "cfg", if on { b"on\n" } else { b"off\n" }, false)
        })
        .map_err(|e| (1, format!("cannot write {shown}: {e}")))?;
    if on && let Some(root) = cache_root_dir() {
        let _ = fs::remove_file(root.join(STAMP));
    }
    let (effective, why) = autoupdate_policy();
    if json {
        return Ok(format!(
            "{{\"auto_update\":{effective},\"configured\":{on},\"source\":\"{}\",\"config_path\":\"{}\"}}\n",
            sys::json_escape(why),
            sys::json_escape(&shown)
        ));
    }
    let mut msg = format!("zmap auto-update turned {mode} ({shown})\n");
    if effective != on {
        let _ = writeln!(msg, "note: {why} is set in this environment and overrides it");
    }
    Ok(msg)
}

fn touch_stamp(root: &Path) -> io::Result<()> {
    let body = format!("{}\n", sys::unix_now_secs());
    atomic_write_private(&root.join(STAMP), "stamp", body.as_bytes(), false)
}

fn claim_daily_slot(root: &Path) -> bool {
    let lock = root.join("autoupdate.lock");
    if modified_within(&lock, STALE_AFTER) == Some(false) {
        let _ = fs::remove_file(&lock);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    if create_private_dir_all(root).is_err() || opts.open(&lock).is_err() {
        return false;
    }
    let won = modified_within(&root.join(STAMP), CHECK_INTERVAL) != Some(true)
        && touch_stamp(root).is_ok();
    let _ = fs::remove_file(&lock);
    won
}

fn background_updatable_exe() -> Option<PathBuf> {
    let exe = env::current_exe().ok().map(|p| fs::canonicalize(&p).unwrap_or(p))?;
    if is_build_artifact(&exe) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
        let dir = std::ffi::CString::new(exe.parent()?.as_os_str().as_bytes()).ok()?;
        if fs::metadata(&exe).ok()?.uid() != sys::euid()
            || unsafe { libc::access(dir.as_ptr(), libc::W_OK) } != 0
        {
            return None;
        }
    }
    Some(exe)
}

/// Spawns a detached `zmap --update --quiet-auto` at most once per 24h without blocking the caller.
pub(crate) fn maybe_spawn_background_autoupdate() {
    const SKIP_ENV: &str = "CI RUST_TEST_THREADS NEXTEST NEXTEST_RUN_ID CARGO_MANIFEST_DIR \
        ZMAP_BYPASS ZMAP_AUTOUPDATE_CHILD";
    if cfg!(test) || cfg!(not(any(unix, windows))) {
        return;
    }
    let Some(root) = cache_root_dir() else { return };
    if modified_within(&root.join(STAMP), CHECK_INTERVAL) == Some(true)
        || SKIP_ENV.split_ascii_whitespace().any(|k| env::var_os(k).is_some())
    {
        return;
    }
    if !is_autoupdate_enabled() || env::current_exe().is_ok_and(|e| is_package_managed_binary(&e)) {
        if env_bool("ZMAP_NO_AUTO_UPDATE") != Some(true) && env_bool("ZMAP_AUTO_UPDATE").is_none() {
            let _ = claim_daily_slot(&root);
        }
        return;
    }
    let Some(exe) = background_updatable_exe() else {
        if !env::current_exe().is_ok_and(|e| is_build_artifact(&e)) {
            let _ = claim_daily_slot(&root);
        }
        return;
    };
    if !claim_daily_slot(&root) {
        return;
    }
    let mut cmd = Command::new(exe);
    for k in [
        "ZMAP_SHIM_PIDS",
        "ZMAP_SHIM_INOS",
        "ZMAP_SHIM_DEPTH",
        "ZMAP_GITHUB_REPO",
        "ZMAP_UPDATE_BASE_URL",
        "ZMAP_UPDATE_LATEST_TAG",
        "ZMAP_UPDATE_TARGET",
        "ZMAP_UPDATE_INSTALL_DIR",
    ] {
        cmd.env_remove(k);
    }
    cmd.current_dir(&root)
        .env("ZMAP_AUTOUPDATE_CHILD", "1")
        .args(["--update", "--quiet-auto"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0).pre_exec(|| {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
            close_extra_fds_on_exec();
            Ok(())
        });
    }
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000 | 0x0000_0200);
    let _ = cmd.spawn();
}

#[cfg(unix)]
fn close_extra_fds_on_exec() {
    // Mark all inherited FDs >= 3 as `FD_CLOEXEC` (never raw `close`, which would break Rust's
    // internal `CLOEXEC` exec-error pipe inside `pre_exec`).
    #[cfg(target_os = "linux")]
    {
        const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
        if unsafe {
            libc::syscall(libc::SYS_close_range, 3 as libc::c_uint, !0u32, CLOSE_RANGE_CLOEXEC)
        } == 0
        {
            return;
        }
    }
    let mut rlim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    let cap =
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 && rlim.rlim_cur > 3 {
            #[allow(clippy::unnecessary_cast)]
            {
                (rlim.rlim_cur as u64).min(4096) as libc::c_int
            }
        } else {
            1024
        };
    for fd in 3..cap {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum PreIdent {
    Number(u64),
    Word(String),
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct SemverKey {
    core: [u64; 3],
    is_release: bool,
    pre: Vec<PreIdent>,
}

fn parse_semver(raw: &str) -> Option<SemverKey> {
    let idents_ok = |s: &str| {
        s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    };
    let t = raw.strip_prefix('v').unwrap_or(raw);
    let (rest, build) = t.split_once('+').map_or((t, None), |(r, b)| (r, Some(b)));
    let (core, pre) = rest.split_once('-').map_or((rest, None), |(c, p)| (c, Some(p)));
    if t.len() > 64 || [build, pre].into_iter().flatten().any(|s| !idents_ok(s)) {
        return None;
    }
    let nums = core.split('.').map(|n| n.parse().ok()).collect::<Option<Vec<u64>>>()?;
    let ident = |s: &str| s.parse().map_or_else(|_| PreIdent::Word(s.into()), PreIdent::Number);
    let pre_idents = pre.map_or_else(Vec::new, |p| p.split('.').map(ident).collect());
    Some(SemverKey { core: nums.try_into().ok()?, is_release: pre.is_none(), pre: pre_idents })
}

fn is_valid_release_tag(tag: &str) -> bool {
    parse_semver(tag).is_some()
}

fn lookup_expected_sha256(sums: &str, archive: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (hash, file) = line.trim().split_once([' ', '\t'])?;
        let hit = file.trim_start_matches([' ', '\t', '*']) == archive
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit());
        hit.then(|| hash.to_ascii_lowercase())
    })
}

fn extract_json_tag_name(json: &str) -> Option<&str> {
    json.split("\"tag_name\"").skip(1).find_map(|rest| {
        let val = rest.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
        val.split_once('"').map(|(tag, _)| tag).filter(|t| is_valid_release_tag(t))
    })
}

fn extract_tag_from_url(url: &str) -> Option<&str> {
    let (_, tag) = url.trim().split(['?', '#']).next()?.rsplit_once("/releases/tag/")?;
    Some(tag.trim_end_matches('/')).filter(|t| is_valid_release_tag(t))
}

fn is_safe_archive_entry(entry: &str) -> bool {
    !entry.is_empty()
        && !entry.starts_with(['/', '\\', ' '])
        && !entry.contains(':')
        && !entry.bytes().any(|b| b < 0x20)
        && !entry.split(['/', '\\']).any(|seg| seg.trim() == "..")
}

fn is_regular_or_dir_tar_line(line: &str) -> bool {
    let Some(mode) = line.split_ascii_whitespace().next() else { return false };
    mode.starts_with(['-', 'd'])
        || (mode.len() == 9
            && mode.starts_with('r')
            && mode
                .bytes()
                .all(|b| matches!(b, b'r' | b'w' | b'x' | b's' | b'S' | b't' | b'T' | b'-')))
}

fn current_target_triple(os: &str, arch: &str) -> String {
    match os {
        "linux" if cfg!(target_env = "musl") => format!("{arch}-unknown-linux-musl"),
        "linux" => format!("{arch}-unknown-linux-"),
        "macos" => format!("{arch}-apple-darwin"),
        "windows" => format!("{arch}-pc-windows-msvc"),
        "solaris" | "illumos" => format!("{arch}-pc-{os}"),
        _ => format!("{arch}-unknown-{os}"),
    }
}

fn release_targets(allow_override: bool) -> Result<Vec<&'static str>, String> {
    let (os, mut arch) = (env::consts::OS, env::consts::ARCH);
    if (os, arch) == ("macos", "x86_64")
        && run(Command::new("/usr/sbin/sysctl").args(["-n", "hw.optional.arm64"]))
            .is_some_and(|o| o.trim() == "1")
    {
        arch = "aarch64";
    }
    let native = current_target_triple(os, arch);
    let want =
        if allow_override { env::var("ZMAP_UPDATE_TARGET").unwrap_or(native) } else { native };
    let hits: Vec<_> =
        RELEASE_TARGETS.split_ascii_whitespace().filter(|t| t.starts_with(want.trim())).collect();
    if hits.is_empty() || want.trim().is_empty() {
        return Err(format!("no prebuilt release for '{want}'; build from source"));
    }
    Ok(hits)
}

fn run(cmd: &mut Command) -> Option<String> {
    let out = cmd
        .env("LC_ALL", "C")
        .env_remove("TAR_OPTIONS")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
fn powershell(script: &str) -> Command {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    cmd
}

fn download(url: &str, dest: &Path, allow_file_url: bool) -> Result<(), String> {
    const TOOLS: [(bool, &str, &str); 4] = [
        (
            true,
            CURL,
            "-q -fsSL --proto =https --proto-redir =https --tlsv1.2 --max-filesize 67108864 --connect-timeout 10 --max-time 180 -o",
        ),
        (cfg!(unix), "wget", "-q --https-only --max-redirect=5 --tries=2 -T 30 -O"),
        (cfg!(any(target_os = "freebsd", target_os = "dragonfly")), "fetch", "-q -T 30 -o"),
        (cfg!(target_os = "openbsd"), "ftp", "-V -o"),
    ];
    if let Some(local) = url.strip_prefix("file://") {
        if !allow_file_url {
            return Err("refusing file:// update URL in background auto-update".into());
        }
        let local = if cfg!(windows) { local.trim_start_matches('/') } else { local };
        return fs::copy(local, dest).map(drop).map_err(|e| format!("cannot read {local}: {e}"));
    }
    if !url.starts_with("https://") {
        return Err(format!("refusing non-HTTPS update URL: {url}"));
    }
    let fetched = TOOLS.into_iter().filter(|t| t.0).any(|(_, tool, args)| {
        run(Command::new(tool).args(args.split_ascii_whitespace()).arg(dest).arg(url)).is_some()
    });
    #[cfg(windows)]
    let fetched = fetched
        || {
            const PS_GET: &str = r"$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 180 -Uri $env:ZMAP_UPD_URL -OutFile $env:ZMAP_UPD_OUT";
            run(powershell(PS_GET).env("ZMAP_UPD_URL", url).env("ZMAP_UPD_OUT", dest)).is_some()
        };
    if fetched { Ok(()) } else { Err(format!("download failed: {url}")) }
}

fn latest_release_tag(repo: &str, staging: &Path, allow_override: bool) -> Result<String, String> {
    if allow_override && let Ok(tag) = env::var("ZMAP_UPDATE_LATEST_TAG") {
        return Some(tag.trim().to_owned())
            .filter(|t| is_valid_release_tag(t))
            .ok_or_else(|| "ZMAP_UPDATE_LATEST_TAG is not a valid release tag".into());
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut head = Command::new(CURL);
    head.args([
        "-q",
        "-fsSLI",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--max-time",
        "20",
        "-o",
        null,
    ]);
    head.args(["-w", "%{url_effective}"]).arg(format!("{repo}/releases/latest"));
    if let Some(tag) = run(&mut head).as_deref().and_then(extract_tag_from_url) {
        return Ok(tag.to_owned());
    }
    let api = repo.replace("https://github.com/", "https://api.github.com/repos/");
    let json = staging.join("latest.json");
    download(&format!("{api}/releases/latest"), &json, false)?;
    let body = fs::read(&json).map_err(|e| e.to_string())?;
    extract_json_tag_name(&String::from_utf8_lossy(&body))
        .map(str::to_owned)
        .ok_or_else(|| "GitHub returned no usable release tag".into())
}

struct Staging(PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn sweep_stale_update_dirs(cache_root: &Path) {
    for ent in fs::read_dir(cache_root).into_iter().flatten().flatten() {
        if ent.file_name().to_string_lossy().starts_with("update-tmp.")
            && modified_within(&ent.path(), Duration::from_secs(3600)) == Some(false)
        {
            let _ = fs::remove_dir_all(ent.path());
        }
    }
}

#[cfg(windows)]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    let sys_tar = env_path("SystemRoot")
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("tar.exe");
    if sys_tar.is_file() {
        let tvf = run(Command::new(&sys_tar).arg("-tvf").arg(archive)).filter(|s| !s.is_empty());
        let tf = run(Command::new(&sys_tar).arg("-tf").arg(archive)).filter(|s| !s.is_empty());
        if let (Some(modes), Some(names)) = (tvf, tf) {
            if !modes.lines().all(is_regular_or_dir_tar_line) {
                return Err("refusing release archive: it contains links or special files".into());
            }
            if !names.lines().all(is_safe_archive_entry) {
                return Err("refusing release archive: it contains unsafe paths".into());
            }
            if run(Command::new(&sys_tar).arg("-xf").arg(archive).arg("-C").arg(dest)).is_some() {
                return Ok(());
            }
        }
    }
    const PS_UNZIP: &str = r"$ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [System.IO.Compression.ZipFile]::OpenRead($env:ZMAP_UPD_ZIP)
        try { foreach ($e in $z.Entries) {
            if ($e.FullName -match '^[\\/ ]|:|(^|[\\/])\s*\.\.\s*([\\/]|$)') { throw 'unsafe entry' }
        } } finally { $z.Dispose() }
        [System.IO.Compression.ZipFile]::ExtractToDirectory($env:ZMAP_UPD_ZIP, $env:ZMAP_UPD_DEST)";
    run(powershell(PS_UNZIP).env("ZMAP_UPD_ZIP", archive).env("ZMAP_UPD_DEST", dest))
        .map(drop)
        .ok_or_else(|| "refusing release archive: unsafe entries or corrupt zip".into())
}

#[cfg(not(windows))]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    let try_tar_z = || -> Option<Result<(), String>> {
        let tvzf = run(Command::new("tar").arg("-tvzf").arg(archive)).filter(|s| !s.is_empty())?;
        let tzf = run(Command::new("tar").arg("-tzf").arg(archive)).filter(|s| !s.is_empty())?;
        if !tvzf.lines().all(is_regular_or_dir_tar_line) {
            return Some(
                Err("refusing release archive: it contains links or special files".into()),
            );
        }
        if !tzf.lines().all(is_safe_archive_entry) {
            return Some(Err("refusing release archive: it contains unsafe paths".into()));
        }
        Some(
            run(Command::new("tar").arg("-xzf").arg(archive).arg("-C").arg(dest))
                .map(drop)
                .ok_or_else(|| "cannot unpack release archive".into()),
        )
    };
    if let Some(res) = try_tar_z() {
        return res;
    }
    // Solaris / Illumos / legacy SVR4 `tar` lacks `-z`; decompress via `gzip -dc` into staging first.
    let raw_tar = dest.join(".zmap-unpacked.tar");
    let dec = Command::new("gzip")
        .args(["-dc"])
        .arg(archive)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success() && !o.stdout.is_empty())
        .ok_or_else(|| "release archive is corrupt or `tar`/`gzip` is unavailable".to_string())?;
    fs::write(&raw_tar, &dec.stdout).map_err(|e| format!("cannot stage tar: {e}"))?;
    let res = (|| -> Result<(), String> {
        let tvf = run(Command::new("tar").arg("-tvf").arg(&raw_tar))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "release archive is corrupt or `tar` is unavailable".to_string())?;
        let tf = run(Command::new("tar").arg("-tf").arg(&raw_tar))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "release archive is corrupt or `tar` is unavailable".to_string())?;
        if !tvf.lines().all(is_regular_or_dir_tar_line) {
            return Err("refusing release archive: it contains links or special files".into());
        }
        if !tf.lines().all(is_safe_archive_entry) {
            return Err("refusing release archive: it contains unsafe paths".into());
        }
        run(Command::new("tar").arg("-xf").arg(&raw_tar).arg("-C").arg(dest))
            .map(drop)
            .ok_or_else(|| "cannot unpack release archive".into())
    })();
    let _ = fs::remove_file(&raw_tar);
    res
}

fn only_files_and_dirs(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut rd| {
        rd.all(|ent| {
            ent.and_then(|e| Ok((e.file_type()?, e.path())))
                .is_ok_and(|(t, p)| t.is_file() || (t.is_dir() && only_files_and_dirs(&p)))
        })
    })
}

fn stage_target(
    base: &str,
    target: &str,
    sums: &str,
    staging: &Path,
    expected_ver: Option<&str>,
    allow_file_url: bool,
) -> Result<Result<PathBuf, String>, String> {
    let ext = if target.contains("windows") { "zip" } else { "tar.gz" };
    let name = format!("zmap-{target}.{ext}");
    let Some(want) = lookup_expected_sha256(sums, &name) else {
        return Ok(Err(format!("SHA256SUMS has no entry for {name}")));
    };
    let (archive, unpacked) = (staging.join(&name), staging.join(target));
    download(&format!("{base}/{name}"), &archive, allow_file_url)?;
    let got = sha256_file_hex(&archive).map_err(|e| format!("cannot read {name}: {e}"))?;
    if got != want {
        return Err(format!("SHA-256 mismatch for {name}: expected {want}, got {got}"));
    }
    create_private_dir_all(&unpacked).map_err(|e| e.to_string())?;
    unpack_archive(&archive, &unpacked)?;
    if !only_files_and_dirs(&unpacked) {
        return Err(format!("refusing {name}: it unpacked links or special files"));
    }
    let bin_name = format!("zmap{EXE}");
    let bin = [unpacked.join(&bin_name), unpacked.join(format!("zmap-{target}")).join(&bin_name)]
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{name} has no {bin_name}"))?;
    let mut probe = Command::new(&bin);
    probe.env("ZMAP_AUTOUPDATE_CHILD", "1").arg("--version");
    let runs = run(&mut probe).is_some_and(|s| {
        let trimmed = s.trim();
        let Some(reported) = trimmed.strip_prefix("zmap ") else { return false };
        let reported_ver = reported.split_ascii_whitespace().next().unwrap_or("");
        expected_ver.is_none_or(|ev| reported_ver == ev)
    });
    Ok(if runs {
        Ok(bin)
    } else {
        Err(format!("the {target} build does not run here or reported mismatched version"))
    })
}

fn sweep_retired_binaries(dir: &Path) {
    for ent in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        let is_ours = ["zmap"]
            .into_iter()
            .chain(crate::wrapper::MANAGED_SHIM_NAMES.iter().copied())
            .any(|b| {
                name.starts_with(&format!(".{b}{EXE}.new."))
                    || name.starts_with(&format!("{b}{EXE}.old."))
            });
        if is_ours && modified_within(&ent.path(), STALE_AFTER) == Some(false) {
            let _ = fs::remove_file(ent.path());
        }
    }
}

fn replace_binary(src: &Path, dir: &Path, name: &str, prefer_hardlink: bool) -> Result<(), String> {
    let (dst, pid) = (dir.join(name), std::process::id());
    let tmp = dir.join(format!(".{name}.new.{pid}"));
    let _ = fs::remove_file(&tmp);
    let swap = || -> io::Result<()> {
        let linked = prefer_hardlink && fs::hard_link(src, &tmp).is_ok();
        if !linked {
            fs::copy(src, &tmp)?;
            #[cfg(unix)]
            fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            OpenOptions::new().write(true).open(&tmp)?.sync_all()?;
        }
        #[cfg(windows)]
        if fs::symlink_metadata(&dst).is_ok() {
            let old = dir.join(format!("{name}.old.{pid}"));
            let _ = fs::remove_file(&old);
            fs::rename(&dst, &old)?;
            if let Err(e) = fs::rename(&tmp, &dst) {
                let _ = fs::rename(&old, &dst);
                return Err(e);
            }
            let _ = fs::remove_file(&old);
            return Ok(());
        }
        fs::rename(&tmp, &dst)
    };
    swap().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", dst.display())
    })
}

fn install_dir(force: bool, allow_override: bool) -> Result<PathBuf, String> {
    if allow_override && let Some(dir) = env_path("ZMAP_UPDATE_INSTALL_DIR") {
        return if dir.is_absolute() { Ok(dir) } else { Err(format!("not absolute: {dir:?}")) };
    }
    let exe = env::current_exe().and_then(fs::canonicalize).map_err(|e| e.to_string())?;
    if !force && is_package_managed_binary(&exe) {
        return Err(format!(
            "{} was installed by a package manager; update through it, or pass --force",
            exe.display()
        ));
    }
    exe.parent().map(Path::to_path_buf).ok_or_else(|| "zmap has no parent folder".into())
}

fn refresh_already_wired_skills(new_bin: &Path) {
    let Some(home) = user_home_dir() else { return };
    let bundled = new_bin
        .parent()
        .and_then(|d| {
            [d.join("SKILL.md"), d.join("skills/zenmap/SKILL.md")]
                .into_iter()
                .find_map(|p| read_source_bounded(&p, 262_144).ok())
        })
        .and_then(|b| String::from_utf8(b).ok());
    let skill_md = bundled.as_deref().unwrap_or(crate::tools::EMBEDDED_SKILL_MD);
    for a in crate::tools::collect_harness_audits(&home) {
        if a.wired {
            let prev = fs::read_to_string(&a.skill_path).ok();
            if prev.as_deref() != Some(skill_md) {
                let _ = crate::tools::write_preserving_hardlinks(
                    &a.skill_path,
                    prev.as_deref(),
                    skill_md,
                );
            }
        }
    }
}

fn perform_update(
    check_only: bool,
    force: bool,
    quiet_auto: bool,
    json: bool,
) -> Result<String, String> {
    let allow_override = !quiet_auto;
    let root = cache_root_dir().ok_or("cannot resolve a private cache directory")?;
    create_private_dir_all(&root)
        .map_err(|e| format!("cannot initialize {}: {e}", root.display()))?;
    sweep_stale_update_dirs(&root);
    let staging = Staging(root.join(format!("update-tmp.{}", std::process::id())));
    let _ = fs::remove_dir_all(&staging.0);
    create_private_dir_all(&staging.0)
        .map_err(|e| format!("cannot stage in {}: {e}", root.display()))?;
    let repo = github_repo_url(allow_override)?;
    let tag = latest_release_tag(&repo, &staging.0, allow_override)?;
    let ver = tag.strip_prefix('v').unwrap_or(&tag);
    let newer = parse_semver(ver) > parse_semver(VERSION);
    if !check_only {
        let _ = touch_stamp(&root);
    }
    if !newer && (check_only || !force) {
        return Ok(if json {
            format!(
                "{{\"current\":\"{VERSION}\",\"latest\":\"{ver}\",\"update_available\":false,\"updated\":false}}\n"
            )
        } else {
            format!("zmap {VERSION} is up to date (latest release: {ver})\n")
        });
    }
    if check_only {
        return Ok(if json {
            format!(
                "{{\"current\":\"{VERSION}\",\"latest\":\"{ver}\",\"update_available\":true,\"updated\":false}}\n"
            )
        } else {
            format!("Update available: zmap {VERSION} -> {ver} (run `zmap --update`)\n")
        });
    }

    let dir = install_dir(force, allow_override)?;
    let custom_base = allow_override.then(|| env::var("ZMAP_UPDATE_BASE_URL").ok()).flatten();
    let expected_ver = if custom_base.is_none() { Some(ver) } else { None };
    let base = custom_base.unwrap_or_else(|| format!("{repo}/releases/download/{tag}"));
    let sums_file = staging.0.join("SHA256SUMS");
    download(&format!("{base}/SHA256SUMS"), &sums_file, allow_override)?;
    let sums = fs::read_to_string(&sums_file).map_err(|e| format!("bad SHA256SUMS: {e}"))?;
    let (mut targets, mut reasons) = (release_targets(allow_override)?.into_iter(), Vec::new());
    let new_bin = loop {
        let Some(target) = targets.next() else { return Err(reasons.join("; ")) };
        match stage_target(&base, target, &sums, &staging.0, expected_ver, allow_override)? {
            Ok(bin) => break bin,
            Err(why) => reasons.push(why),
        }
    };

    sweep_retired_binaries(&dir);
    let zmap_name = format!("zmap{EXE}");
    replace_binary(&new_bin, &dir, &zmap_name, false)?;
    let installed_zmap = dir.join(&zmap_name);
    let mut updated_bins = Vec::with_capacity(6);
    updated_bins.push(zmap_name);
    for &shim_base in crate::wrapper::MANAGED_SHIM_NAMES {
        let shim_name = format!("{shim_base}{EXE}");
        let shim_path = dir.join(&shim_name);
        if fs::symlink_metadata(&shim_path).is_ok_and(|m| m.is_file())
            && crate::wrapper::file_contains_self_marker(&shim_path)
        {
            replace_binary(&installed_zmap, &dir, &shim_name, true)?;
            updated_bins.push(shim_name);
        }
    }
    refresh_already_wired_skills(&new_bin);

    Ok(if json {
        format!(
            "{{\"previous\":\"{VERSION}\",\"version\":\"{ver}\",\"updated\":true,\"install_dir\":\"{}\"}}\n",
            sys::json_escape(&dir.to_string_lossy())
        )
    } else {
        format!(
            "Updated zmap {VERSION} -> {ver} in {} ({}, SHA-256 verified)\n",
            dir.display(),
            updated_bins.join(", ")
        )
    })
}

pub(crate) fn run_update_cli(
    check: bool,
    force: bool,
    quiet: bool,
    json: bool,
) -> Result<String, (i32, String)> {
    match perform_update(check, force, quiet, json) {
        _ if quiet => Ok(String::new()),
        res => res.map_err(|e| (1, format!("zmap update failed: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_archive_safety_and_package_manager_detection() {
        let order = ["0.1.0-rc.2", "0.1.0-rc.10", "v0.1.0", "0.1.2+b.1", "0.2.0", "1.0.0"];
        assert!(order.windows(2).all(|w| parse_semver(w[0]) < parse_semver(w[1])));
        assert!(order.into_iter().all(is_valid_release_tag));
        let bad = ["", "v1.2", "1.2.3.4", "1.2.3-", "1.2.3+", "v1.0.0/../../x", "1..2", "1.2.x"];
        assert!(!bad.into_iter().any(is_valid_release_tag));

        let json = r#"{"body":"\"tag_name\":\"v9.9.9\"","tag_name" : "v0.2.0"}"#;
        assert_eq!(extract_json_tag_name(json), Some("v0.2.0"));
        assert_eq!(extract_tag_from_url("https://x/y/releases/tag/v0.2.0?a#b"), Some("v0.2.0"));

        let sums = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  *zmap-x86_64-unknown-linux-musl.tar.gz\n";
        assert_eq!(
            lookup_expected_sha256(sums, "zmap-x86_64-unknown-linux-musl.tar.gz").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );

        assert!(is_safe_archive_entry("zmap"));
        assert!(is_safe_archive_entry("zmap-x86_64-unknown-linux-musl/zmap"));
        let unsafe_entries = ["/etc/passwd", "a/../../b", " ../x", "C:\\x", "..", ""];
        assert!(!unsafe_entries.into_iter().any(is_safe_archive_entry));

        assert!(is_regular_or_dir_tar_line("-rwxr-xr-x 0/0 12345 2026-12-30 zmap"));
        assert!(is_regular_or_dir_tar_line("drwxr-xr-x 0/0 0 2026-12-30 dir/"));
        assert!(is_regular_or_dir_tar_line("rwxr-xr-x   0/0   12345 Dec 30 22:00 2026 zmap"));
        assert!(!is_regular_or_dir_tar_line("lrwxrwxrwx 0/0 0 2026-12-30 zmap -> /etc/passwd"));
        assert_eq!(current_target_triple("freebsd", "x86_64"), "x86_64-unknown-freebsd");
        assert_eq!(current_target_triple("solaris", "x86_64"), "x86_64-pc-solaris");
        assert_eq!(current_target_triple("windows", "aarch64"), "aarch64-pc-windows-msvc");

        assert!(is_package_managed_binary(Path::new(r"C:\ProgramData\chocolatey\bin\zmap.exe")));
        assert!(is_package_managed_binary(Path::new("/nix/store/abc-zenmap/bin/zmap")));
        assert!(!is_package_managed_binary(Path::new("/home/alice/.local/bin/zmap")));
        assert!(is_build_artifact(Path::new("/w/target/x86_64-unknown-linux-musl/release/zmap")));
    }
}
