//! Loop-safe real-binary discovery for `ctags`, `etags`, and `readtags` drop-in shims.
//!
//! Combines three independent loop guards (ported from `ZenGit`):
//! 1. Canonical `(dev, ino)` / path identity against `current_exe()`.
//! 2. 16-byte `.rodata` signature scan (`ZMAP_SELF_7C3E9A`) to catch copied binaries.
//! 3. `ZMAP_SHIM_PIDS` ancestor PID-chain guard to break wrapper -> wrapper cycles.

use std::{
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[used]
pub static ZMAP_SELF_MARKER: [u8; 16] = *b"ZMAP_SELF_7C3E9A";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShimKind {
    Ctags,
    Etags,
    Readtags,
}

impl ShimKind {
    pub fn from_arg0(arg0: &str) -> Option<Self> {
        let base = Path::new(arg0).file_name().and_then(|s| s.to_str()).unwrap_or(arg0);
        let stem = base.strip_suffix(".exe").unwrap_or(base);
        match stem {
            "ctags" | "universal-ctags" => Some(Self::Ctags),
            "etags" => Some(Self::Etags),
            "readtags" => Some(Self::Readtags),
            _ => None,
        }
    }

    pub fn bin_names(self) -> &'static [&'static str] {
        match self {
            Self::Ctags => &["ctags", "universal-ctags"],
            Self::Etags => &["etags", "ctags"],
            Self::Readtags => &["readtags"],
        }
    }

    pub fn override_env(self) -> &'static str {
        match self {
            Self::Ctags => "ZMAP_REAL_CTAGS",
            Self::Etags => "ZMAP_REAL_ETAGS",
            Self::Readtags => "ZMAP_REAL_READTAGS",
        }
    }
}

pub fn is_bypass_enabled() -> bool {
    env::var("ZMAP_BYPASS").is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
}

pub fn file_contains_self_marker(path: &Path) -> bool {
    let Ok(m) = crate::sys::stat_nofollow(path) else {
        return false;
    };
    if m.is_symlink || m.is_dir {
        return false;
    }
    let Ok(mut f) = crate::sys::open_nosym_ro(path) else {
        return false;
    };
    // Scan in 64 KiB overlapping chunks up to 16 MiB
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
        if n >= 15 {
            overlap.copy_from_slice(&buf[n - 15..n]);
            has_overlap = true;
        } else {
            has_overlap = false;
        }
        total += n;
    }
    false
}

fn is_visited_wrapper_ino(cand: &Path) -> bool {
    let Ok(visited) = env::var("ZMAP_SHIM_INOS") else {
        return false;
    };
    let Ok(m) = fs::metadata(cand) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let tag = format!("{}:{}", m.dev(), m.ino());
        visited.split(',').any(|s| s == tag)
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        let tag = cand.to_string_lossy();
        visited.split(',').any(|s| s == tag.as_ref())
    }
}

fn is_usable_real_candidate(cand: &Path, self_exe: Option<&Path>) -> bool {
    if !crate::sys::is_executable_file(cand) {
        return false;
    }
    if is_visited_wrapper_ino(cand) {
        return false;
    }
    !is_self_binary(cand, self_exe)
}

fn is_self_binary(cand: &Path, self_exe: Option<&Path>) -> bool {
    if let Some(se) = self_exe {
        if cand == se {
            return true;
        }
        if let (Ok(m1), Ok(m2)) = (crate::sys::stat_nofollow(cand), crate::sys::stat_nofollow(se))
            && m1.dev != 0
            && m1.dev == m2.dev
            && m1.ino == m2.ino
        {
            return true;
        }
    }
    match fs::canonicalize(cand) {
        Ok(canon) => self_exe.is_some_and(|se| canon == se) || file_contains_self_marker(&canon),
        Err(_) => file_contains_self_marker(cand),
    }
}

/// Locates the genuine non-`zmap` system binary for `kind` on `PATH` (or via override env var).
pub fn find_real_tool(kind: ShimKind) -> Option<PathBuf> {
    let self_exe = env::current_exe().ok().and_then(|p| fs::canonicalize(&p).ok().or(Some(p)));

    if let Ok(ov) = env::var(kind.override_env())
        && !ov.is_empty()
    {
        let p = PathBuf::from(ov);
        if is_usable_real_candidate(&p, self_exe.as_deref()) {
            return Some(p);
        }
    }

    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            for &bname in kind.bin_names() {
                #[cfg(windows)]
                let cand = dir.join(format!("{bname}.exe"));
                #[cfg(not(windows))]
                let cand = dir.join(bname);

                if is_usable_real_candidate(&cand, self_exe.as_deref()) {
                    return Some(cand);
                }
            }
        }
    }

    for fallback_dir in ["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"] {
        for &bname in kind.bin_names() {
            let cand = Path::new(fallback_dir).join(bname);
            if is_usable_real_candidate(&cand, self_exe.as_deref()) {
                return Some(cand);
            }
        }
    }
    None
}

/// Delegates execution cleanly to the real underlying `ctags`/`etags`/`readtags` binary with
/// PID-chain, inode-chain, and hop-depth loop protection plus exact exit-code propagation.
pub fn exec_fallback(kind: ShimKind, raw_args: &[String]) -> io::Result<i32> {
    let depth: u32 = env::var("ZMAP_SHIM_DEPTH").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    if depth >= 4 {
        return Err(io::Error::other(
            "detected recursive ctags shim loop (depth >= 4); set ZMAP_REAL_CTAGS to your stock ctags path",
        ));
    }
    let my_pid = std::process::id().to_string();
    let prev_chain = env::var("ZMAP_SHIM_PIDS").unwrap_or_default();
    if prev_chain.split(',').any(|p| p == my_pid) {
        return Err(io::Error::other(
            "detected recursive ctags shim loop; set ZMAP_REAL_CTAGS to your stock ctags path",
        ));
    }
    let Some(real_bin) = find_real_tool(kind) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no stock {:?} binary found on PATH for fallback", kind),
        ));
    };
    let next_chain = if prev_chain.is_empty() { my_pid } else { format!("{prev_chain},{my_pid}") };
    let prev_inos = env::var("ZMAP_SHIM_INOS").unwrap_or_default();
    let cand_ino_tag = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&real_bin).map(|m| format!("{}:{}", m.dev(), m.ino())).unwrap_or_default()
        }
        #[cfg(not(unix))]
        {
            real_bin.to_string_lossy().into_owned()
        }
    };
    let next_inos = if cand_ino_tag.is_empty() {
        prev_inos
    } else if prev_inos.is_empty() {
        cand_ino_tag
    } else {
        format!("{prev_inos},{cand_ino_tag}")
    };

    let mut cmd = Command::new(real_bin);
    let stem = Path::new(cmd.get_program())
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if kind == ShimKind::Etags && stem.ends_with("ctags") {
        cmd.arg("-e");
    }
    cmd.args(raw_args)
        .env("ZMAP_SHIM_PIDS", next_chain)
        .env("ZMAP_SHIM_INOS", next_inos)
        .env("ZMAP_SHIM_DEPTH", (depth + 1).to_string())
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let status = cmd.status()?;
    Ok(status.code().unwrap_or(1))
}
