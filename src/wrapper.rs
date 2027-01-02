//! Loop-safe real-binary discovery for `ctags`, `universal-ctags`, `etags`, `readtags`, and
//! `ast-grep` drop-in shims (never touching `sg`, which is `/usr/bin/sg` setgid on Linux).
//!
//! Combines four independent loop guards:
//! 1. `.bak-pre-zmap` backup lookup in `zmap`'s install directory.
//! 2. Canonical `(dev, ino)` / path identity against `current_exe()`.
//! 3. 16-byte `.rodata` signature scan (`ZMAP_SELF_7C3E9A`) to catch copied binaries.
//! 4. `ZMAP_SHIM_PIDS` / `ZMAP_SHIM_INOS` / `ZMAP_SHIM_DEPTH` chain guards to break wrapper loops.

use std::{
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[used]
pub static ZMAP_SELF_MARKER: [u8; 16] = *b"ZMAP_SELF_7C3E9A";

pub(crate) const MANAGED_SHIM_NAMES: &[&str] =
    &["zenmap", "ctags", "universal-ctags", "etags", "readtags", "ast-grep"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ShimKind {
    Ctags,
    Etags,
    Readtags,
    AstGrep,
}

impl ShimKind {
    pub(crate) fn from_arg0(arg0: &str) -> Option<Self> {
        let base = Path::new(arg0).file_name().and_then(|s| s.to_str()).unwrap_or(arg0);
        let low = base.to_ascii_lowercase();
        match low.strip_suffix(".exe").unwrap_or(&low) {
            "ctags" | "universal-ctags" => Some(Self::Ctags),
            "etags" => Some(Self::Etags),
            "readtags" => Some(Self::Readtags),
            "ast-grep" => Some(Self::AstGrep),
            _ => None,
        }
    }

    fn bin_names(self) -> &'static [&'static str] {
        match self {
            Self::Ctags => &["ctags", "universal-ctags"],
            Self::Etags => &["etags", "ctags"],
            Self::Readtags => &["readtags"],
            Self::AstGrep => &["ast-grep"],
        }
    }

    fn override_env(self) -> &'static str {
        match self {
            Self::Ctags => "ZMAP_REAL_CTAGS",
            Self::Etags => "ZMAP_REAL_ETAGS",
            Self::Readtags => "ZMAP_REAL_READTAGS",
            Self::AstGrep => "ZMAP_REAL_AST_GREP",
        }
    }
}

pub(crate) fn is_bypass_enabled() -> bool {
    env::var("ZMAP_BYPASS").is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
}

pub(crate) fn file_contains_self_marker(path: &Path) -> bool {
    let Ok(m) = crate::sys::stat_nofollow(path) else { return false };
    if m.is_symlink || m.is_dir {
        return false;
    }
    let Ok(mut f) = crate::sys::open_nosym_ro(path) else { return false };
    let mut buf = vec![0u8; 65_536];
    let mut overlap = [0u8; 15];
    let mut has_overlap = false;
    let mut total = 0usize;

    while total < (16 << 20) {
        let Ok(n) = f.read(&mut buf) else { break };
        if n == 0 {
            break;
        }
        if has_overlap {
            let mut boundary = [0u8; 30];
            boundary[..15].copy_from_slice(&overlap);
            let take = n.min(15);
            boundary[15..15 + take].copy_from_slice(&buf[..take]);
            if boundary[..15 + take].windows(16).any(|w| w == ZMAP_SELF_MARKER) {
                return true;
            }
        }
        if buf[..n].windows(16).any(|w| w == ZMAP_SELF_MARKER) {
            return true;
        }
        has_overlap = n >= 15;
        if has_overlap {
            overlap.copy_from_slice(&buf[n - 15..n]);
        }
        total += n;
    }
    false
}

fn candidate_ino_tag(cand: &Path) -> Option<String> {
    let m = fs::metadata(cand).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(format!("{}:{}", m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        let canon = fs::canonicalize(cand).unwrap_or_else(|_| cand.to_path_buf());
        let norm = canon.to_string_lossy().to_ascii_lowercase();
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in norm.as_bytes() {
            let c = if b == b'\\' { b'/' } else { b };
            h ^= c as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        Some(format!("{h:016x}"))
    }
}

fn is_usable_real_candidate(cand: &Path, self_exe: Option<&Path>) -> bool {
    if !crate::sys::is_executable_file(cand) {
        return false;
    }
    if let Ok(visited) = env::var("ZMAP_SHIM_INOS")
        && let Some(tag) = candidate_ino_tag(cand)
        && visited.split(',').any(|s| s == tag)
    {
        return false;
    }
    let mut self_size: u64 = 0;
    if let Some(se) = self_exe {
        if cand == se {
            return false;
        }
        if let (Ok(m1), Ok(m2)) = (crate::sys::stat_nofollow(cand), crate::sys::stat_nofollow(se)) {
            self_size = m2.size;
            if m1.dev != 0 && m1.dev == m2.dev && m1.ino == m2.ino {
                return false;
            }
        }
    }
    let check_target = fs::canonicalize(cand).ok();
    if let Some(ref canon) = check_target
        && self_exe == Some(canon.as_path())
    {
        return false;
    }
    let probe = check_target.as_deref().unwrap_or(cand);
    // Fast size screen: skip scanning multi-MiB binaries (`ast-grep.exe`, stock `ctags.exe`)
    // that are much larger than `zmap` itself.
    if self_size > 0
        && let Ok(mc) = fs::metadata(probe)
        && mc.len() > self_size.saturating_add(2 << 20).max(4 << 20)
    {
        return true;
    }
    !file_contains_self_marker(probe)
}

/// Iterates candidate executable paths across `$PATH`, optional `~/.local/bin`, and Unix system dirs.
pub(crate) fn find_in_search_paths(
    bin_names: &[&str],
    include_user_local: bool,
    mut accept: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    let exe_name = |b: &str| -> String { format!("{b}{}", env::consts::EXE_SUFFIX) };
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            for &b in bin_names {
                let cand = dir.join(exe_name(b));
                if accept(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    if include_user_local && let Some(home) = crate::sys::user_home_dir() {
        let local_bin = home.join(".local").join("bin");
        for &b in bin_names {
            let cand = local_bin.join(exe_name(b));
            if accept(&cand) {
                return Some(cand);
            }
        }
    }
    #[cfg(unix)]
    for fallback_dir in ["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin"] {
        for &b in bin_names {
            let cand = Path::new(fallback_dir).join(b);
            if accept(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

/// Locates the genuine non-`zmap` system binary for `kind` on `PATH` (or via override / backup).
pub(crate) fn find_real_tool(kind: ShimKind) -> Option<PathBuf> {
    if env::var_os("ZMAP_NO_FALLBACK_FOR_TEST").is_some() {
        return None;
    }
    let self_exe = env::current_exe().ok().and_then(|p| fs::canonicalize(&p).ok().or(Some(p)));
    if let Ok(ov) = env::var(kind.override_env())
        && !ov.is_empty()
    {
        let p = PathBuf::from(ov);
        if is_usable_real_candidate(&p, self_exe.as_deref()) {
            return Some(p);
        }
    }
    let mut backup_dirs: Vec<PathBuf> = Vec::with_capacity(3);
    if let Some(dir) = self_exe.as_deref().and_then(Path::parent) {
        backup_dirs.push(dir.to_path_buf());
    }
    if let Ok(id) = env::var("ZMAP_INSTALL_DIR")
        && !id.is_empty()
    {
        let p = PathBuf::from(id);
        if !backup_dirs.iter().any(|d| d == &p) {
            backup_dirs.push(p);
        }
    }
    if let Some(home) = crate::sys::user_home_dir() {
        let lb = home.join(".local").join("bin");
        if !backup_dirs.iter().any(|d| d == &lb) {
            backup_dirs.push(lb);
        }
    }
    for dir in &backup_dirs {
        for &b in kind.bin_names() {
            let bak = dir.join(format!("{b}{}.bak-pre-zmap", env::consts::EXE_SUFFIX));
            if is_usable_real_candidate(&bak, self_exe.as_deref()) {
                return Some(bak);
            }
        }
    }
    let found = find_in_search_paths(kind.bin_names(), false, |c| {
        is_usable_real_candidate(c, self_exe.as_deref())
    });
    if kind == ShimKind::AstGrep
        && found.is_none()
        && let Some(home) = crate::sys::user_home_dir()
    {
        let cargo_sg =
            home.join(".cargo").join("bin").join(format!("ast-grep{}", env::consts::EXE_SUFFIX));
        if is_usable_real_candidate(&cargo_sg, self_exe.as_deref()) {
            return Some(cargo_sg);
        }
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    if matches!(kind, ShimKind::Ctags | ShimKind::Etags)
        && found.as_deref() == Some(Path::new("/usr/bin/ctags"))
    {
        for alt in [
            "/opt/homebrew/bin/ctags",
            "/opt/homebrew/bin/universal-ctags",
            "/usr/local/bin/ctags",
            "/usr/local/bin/universal-ctags",
            "/usr/local/bin/uctags",
            "/opt/local/bin/ctags",
            "/usr/pkg/bin/uctags",
        ] {
            let p = Path::new(alt);
            if is_usable_real_candidate(p, self_exe.as_deref()) {
                return Some(p.to_path_buf());
            }
        }
        if !is_bypass_enabled() {
            // `/usr/bin/ctags` on macOS and *BSD is legacy 4.4BSD ctags (no `-R`, `--version`,
            // `--languages=`, or `--output-format=`); handle tags natively unless `ZMAP_BYPASS=1`.
            return None;
        }
    }
    found
}

/// Delegates execution cleanly to the real underlying `ctags`/`etags`/`readtags` binary with
/// PID-chain, inode-chain, and hop-depth loop protection plus exact exit-code propagation.
pub(crate) fn exec_fallback(kind: ShimKind, raw_args: &[String]) -> io::Result<i32> {
    let depth: u32 = env::var("ZMAP_SHIM_DEPTH").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    let my_pid = std::process::id().to_string();
    let prev_chain = env::var("ZMAP_SHIM_PIDS").unwrap_or_default();
    if depth >= 4 || prev_chain.split(',').any(|p| p == my_pid) {
        return Err(io::Error::other(
            "detected recursive ctags shim loop; set ZMAP_REAL_CTAGS to your stock ctags path",
        ));
    }
    let real_bin = find_real_tool(kind).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no stock {:?} binary found on PATH for fallback", kind),
        )
    })?;
    let next_chain = if prev_chain.is_empty() { my_pid } else { format!("{prev_chain},{my_pid}") };
    let prev_inos = env::var("ZMAP_SHIM_INOS").unwrap_or_default();
    let next_inos = match candidate_ino_tag(&real_bin) {
        None => prev_inos,
        Some(tag) if prev_inos.is_empty() => tag,
        Some(tag) => format!("{prev_inos},{tag}"),
    };

    let mut cmd = Command::new(&real_bin);
    let stem = real_bin.file_stem().map(|s| s.to_string_lossy().to_ascii_lowercase());
    if kind == ShimKind::Etags && stem.as_deref().is_some_and(|s| s.ends_with("ctags")) {
        cmd.arg("-e");
    }
    let status = cmd
        .args(raw_args)
        .env("ZMAP_SHIM_PIDS", next_chain)
        .env("ZMAP_SHIM_INOS", next_inos)
        .env("ZMAP_SHIM_DEPTH", (depth + 1).to_string())
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;
    Ok(status.code().unwrap_or(1))
}

pub(crate) fn is_managed_shim_file(path: &Path, zmap_exe: Option<&Path>) -> bool {
    let Ok(sm) = fs::symlink_metadata(path) else { return false };
    if sm.file_type().is_symlink() {
        if let Ok(target) = fs::read_link(path)
            && let Some(leaf) = target.file_name().and_then(|s| s.to_str())
            && matches!(leaf.strip_suffix(".exe").unwrap_or(leaf), "zmap" | "zenmap")
        {
            return true;
        }
        if let (Ok(c1), Some(Ok(c2))) = (fs::canonicalize(path), zmap_exe.map(fs::canonicalize)) {
            return c1 == c2;
        }
        return false;
    }
    if !sm.is_file() {
        return false;
    }
    if let Some(ze) = zmap_exe
        && let (Ok(m1), Ok(m2)) = (crate::sys::stat_nofollow(path), crate::sys::stat_nofollow(ze))
        && m1.dev != 0
        && m1.dev == m2.dev
        && m1.ino == m2.ino
    {
        return true;
    }
    file_contains_self_marker(path)
}

pub(crate) fn default_shim_dir(explicit_home: Option<&Path>) -> Option<PathBuf> {
    if let Some(h) = explicit_home {
        return Some(h.join(".local").join("bin"));
    }
    if let Ok(d) = env::var("ZMAP_INSTALL_DIR")
        && !d.is_empty()
    {
        return Some(PathBuf::from(d));
    }
    if let Ok(ov) = env::var("ZMAP_AGENT_HOME")
        && !ov.is_empty()
    {
        return Some(PathBuf::from(ov).join(".local").join("bin"));
    }
    crate::sys::user_home_dir().map(|h| h.join(".local").join("bin"))
}

pub(crate) fn wire_tool_shims(install_dir: &Path) -> io::Result<Vec<String>> {
    fs::create_dir_all(install_dir)?;
    let exe_sfx = env::consts::EXE_SUFFIX;
    let zmap_in_dir = install_dir.join(format!("zmap{exe_sfx}"));
    let cur_exe = env::current_exe().ok();
    let target_exe: PathBuf = if zmap_in_dir.is_file() {
        zmap_in_dir.clone()
    } else if let Some(ce) = cur_exe {
        ce
    } else {
        return Ok(Vec::new());
    };

    let has_ast_grep = find_real_tool(ShimKind::AstGrep).is_some()
        || fs::symlink_metadata(install_dir.join(format!("ast-grep{exe_sfx}.bak-pre-zmap")))
            .is_ok();

    let mut wired = Vec::with_capacity(MANAGED_SHIM_NAMES.len());
    for &shim in MANAGED_SHIM_NAMES {
        if shim == "ast-grep" && !has_ast_grep {
            continue;
        }
        let dst = install_dir.join(format!("{shim}{exe_sfx}"));
        let bak = install_dir.join(format!("{shim}{exe_sfx}.bak-pre-zmap"));
        if fs::symlink_metadata(&dst).is_ok() {
            if !is_managed_shim_file(&dst, Some(&target_exe)) {
                let _ = fs::remove_file(&bak);
                fs::rename(&dst, &bak)?;
            } else {
                let _ = fs::remove_file(&dst);
            }
        }
        #[cfg(unix)]
        {
            if zmap_in_dir.is_file() {
                std::os::unix::fs::symlink(format!("zmap{exe_sfx}"), &dst)?;
            } else {
                std::os::unix::fs::symlink(&target_exe, &dst)?;
            }
        }
        #[cfg(windows)]
        {
            if fs::hard_link(&target_exe, &dst).is_err() {
                fs::copy(&target_exe, &dst)?;
            }
        }
        wired.push(shim.to_string());
    }
    Ok(wired)
}

pub(crate) fn unwire_tool_shims(install_dir: &Path) -> io::Result<usize> {
    if !install_dir.is_dir() {
        return Ok(0);
    }
    let exe_sfx = env::consts::EXE_SUFFIX;
    let zmap_in_dir = install_dir.join(format!("zmap{exe_sfx}"));
    let cur_exe = env::current_exe().ok();
    let ref_exe =
        if zmap_in_dir.is_file() { Some(zmap_in_dir.as_path()) } else { cur_exe.as_deref() };
    let mut changed = 0usize;

    for &shim in MANAGED_SHIM_NAMES {
        let dst = install_dir.join(format!("{shim}{exe_sfx}"));
        let bak = install_dir.join(format!("{shim}{exe_sfx}.bak-pre-zmap"));
        if is_managed_shim_file(&dst, ref_exe) {
            fs::remove_file(&dst)?;
            changed += 1;
        }
        if fs::symlink_metadata(&bak).is_ok() && fs::symlink_metadata(&dst).is_err() {
            fs::rename(&bak, &dst)?;
        }
    }
    Ok(changed)
}

pub(crate) fn active_shims_in_dir(install_dir: &Path) -> Vec<&'static str> {
    let exe_sfx = env::consts::EXE_SUFFIX;
    let zmap_in_dir = install_dir.join(format!("zmap{exe_sfx}"));
    let cur_exe = env::current_exe().ok();
    let ref_exe =
        if zmap_in_dir.is_file() { Some(zmap_in_dir.as_path()) } else { cur_exe.as_deref() };
    MANAGED_SHIM_NAMES
        .iter()
        .copied()
        .filter(|shim| is_managed_shim_file(&install_dir.join(format!("{shim}{exe_sfx}")), ref_exe))
        .collect()
}
