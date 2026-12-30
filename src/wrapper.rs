//! Loop-safe real-binary discovery for `ctags`, `etags`, and `readtags` drop-in shims.
//!
//! Combines three independent loop guards:
//! 1. Canonical `(dev, ino)` / path identity against `current_exe()`.
//! 2. 16-byte `.rodata` signature scan (`ZMAP_SELF_7C3E9A`) to catch copied binaries.
//! 3. `ZMAP_SHIM_PIDS` / `ZMAP_SHIM_INOS` / `ZMAP_SHIM_DEPTH` chain guards to break wrapper loops.

use std::{
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[used]
pub static ZMAP_SELF_MARKER: [u8; 16] = *b"ZMAP_SELF_7C3E9A";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ShimKind {
    Ctags,
    Etags,
    Readtags,
}

impl ShimKind {
    pub(crate) fn from_arg0(arg0: &str) -> Option<Self> {
        let base = Path::new(arg0).file_name().and_then(|s| s.to_str()).unwrap_or(arg0);
        match base.strip_suffix(".exe").unwrap_or(base) {
            "ctags" | "universal-ctags" => Some(Self::Ctags),
            "etags" => Some(Self::Etags),
            "readtags" => Some(Self::Readtags),
            _ => None,
        }
    }

    fn bin_names(self) -> &'static [&'static str] {
        match self {
            Self::Ctags => &["ctags", "universal-ctags"],
            Self::Etags => &["etags", "ctags"],
            Self::Readtags => &["readtags"],
        }
    }

    fn override_env(self) -> &'static str {
        match self {
            Self::Ctags => "ZMAP_REAL_CTAGS",
            Self::Etags => "ZMAP_REAL_ETAGS",
            Self::Readtags => "ZMAP_REAL_READTAGS",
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
        Some(cand.to_string_lossy().into_owned())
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
    if let Some(se) = self_exe {
        if cand == se {
            return false;
        }
        if let (Ok(m1), Ok(m2)) = (crate::sys::stat_nofollow(cand), crate::sys::stat_nofollow(se))
            && m1.dev != 0
            && m1.dev == m2.dev
            && m1.ino == m2.ino
        {
            return false;
        }
    }
    match fs::canonicalize(cand) {
        Ok(canon) => self_exe != Some(canon.as_path()) && !file_contains_self_marker(&canon),
        Err(_) => !file_contains_self_marker(cand),
    }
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

/// Locates the genuine non-`zmap` system binary for `kind` on `PATH` (or via override env var).
pub(crate) fn find_real_tool(kind: ShimKind) -> Option<PathBuf> {
    let self_exe = env::current_exe().ok().and_then(|p| fs::canonicalize(&p).ok().or(Some(p)));
    if let Ok(ov) = env::var(kind.override_env())
        && !ov.is_empty()
    {
        let p = PathBuf::from(ov);
        if is_usable_real_candidate(&p, self_exe.as_deref()) {
            return Some(p);
        }
    }
    let found = find_in_search_paths(kind.bin_names(), false, |c| {
        is_usable_real_candidate(c, self_exe.as_deref())
    });
    #[cfg(target_os = "macos")]
    if matches!(kind, ShimKind::Ctags | ShimKind::Etags)
        && found.as_deref() == Some(Path::new("/usr/bin/ctags"))
    {
        for brew in ["/opt/homebrew/bin/ctags", "/usr/local/bin/ctags", "/opt/local/bin/ctags"] {
            let p = Path::new(brew);
            if is_usable_real_candidate(p, self_exe.as_deref()) {
                return Some(p.to_path_buf());
            }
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
